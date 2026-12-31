"use strict";

const $ = (id) => document.getElementById(id);
// Resources: [name, path, query, columns?, rows?]. Without columns, those of the answer; the ones
// that no row has are left out. rows() turns an item with others inside into plain rows.
const TREND_COLUMNS = ["status", "last_24h_pct", "threshold_pct", "headroom_pct", "days_to_threshold", "days_low", "days_high", "slope_per_day", "model", "r2", "buckets"];
const CHECK_COLUMNS = ["observed_at", "entity_id", "protocol", "target", "success", "latency_ms", "packet_loss_pct", "jitter_ms", "consecutive_failures", "error"];
const INCIDENT_COLUMNS = ["title", "severity", "state", "entity_id", "created_at", "acknowledged_by", "resolved_at", "resolved_by", "id"];
const REMOTE = ["site_id", "agent_id"];
const EVENT_COLUMNS = ["event_type", "severity", "entity_id", "entity_type", "evidence", "source"];
const PORT_COLUMNS = ["if_index", "if_name", "if_descr", "oper_status", "admin_status", "speed_bps", "in_bps", "out_bps", "in_utilization_pct", "out_utilization_pct", "in_errors", "out_errors", "in_discards", "out_discards", "pvid", "observed_at"];
const SILENCE_COLUMNS = ["reason", "entity_id", "entity_type", "subnet", "tag", "starts_at", "expires_at", "recurrence", "created_by", "cancelled_at", "cancelled_by", "id"];
const categories = [
  { id: "overview", name: "Resumen", description: "Qué no va bien ahora, y desde cuándo." },
  { id: "incidents", name: "Incidentes", description: "Incidentes, causas probables y mantenimiento.", resources: [
    ["Incidentes", "/api/v1/incidents", "limit=50&offset=0", INCIDENT_COLUMNS], ["Incidentes abiertos", "/api/v1/incidents", "limit=50&offset=0&state=open", INCIDENT_COLUMNS],
    ["Causas probables", "/api/v1/incidents/hypotheses", "window=24h&limit=50&offset=0", ["summary", "confidence_pct", "basis", "explains", "started_at", "ended_at", "decision", "id"], hypothesisRow],
    ["Cronología", "/api/v1/timeline", "limit=100", ["timestamp", "kind", "entity_id", "summary"]],
    ["Anomalías", "/api/v1/anomalies", "limit=50&offset=0", ["severity", "kind", "entity_id", "protocol", "description", "started_at", "ended_at", "false_positive", "feedback_by", "id"]],
    ["Reglas de alerta", "/api/v1/alerts/rules", "", ["name", "enabled", "firing", "fires_when", "entity_type", "protocol", "severity", "cooldown_seconds", "description", "id"], alertRuleRow],
    ["Silencios", "/api/v1/silences", "limit=50&offset=0", SILENCE_COLUMNS]
  ] },
  { id: "detail", name: "Detalle", description: "Todo lo que se sabe de un dispositivo, una interfaz, un gateway o un servicio." },
  { id: "topology", name: "Topología", description: "Explora los dispositivos y sus relaciones." },
  { id: "monitoring", name: "Monitorización", description: "Resultados de checks y eventos persistidos.", resources: [
    ["Checks", "/api/v1/checks", "limit=50&offset=0", CHECK_COLUMNS], ["Checks fallidos", "/api/v1/checks", "limit=50&offset=0&success=false", CHECK_COLUMNS],
    ["Eventos", "/api/v1/events", "limit=50&offset=0", ["event_ts", ...EVENT_COLUMNS, "correlation_id", "id"], eventRow]
  ] },
  { id: "inventory", name: "Inventario", description: "Dispositivos, interfaces, rutas y redes descubiertos.", resources: [
    ["Dispositivos", "/api/v1/devices", "limit=50&offset=0", ["hostname", "ip", "mac", "device_type", "source", "confidence", "observed_at", "id"]],
    ["Interfaces", "/api/v1/interfaces", "limit=50&offset=0", ["name", "state", "present", "mac", "mtu", "last_seen", "source", "device_id", "id"]],
    ["Rutas", "/api/v1/routes", "limit=50&offset=0", ["destination", "gateway", "interface", "metric", "mask", "family", "present", "last_seen"]],
    ["Subredes", "/api/v1/subnets", "", ["cidr", "interfaces", "evidence", "confidence", "observed_at"]],
    ["Gateways", "/api/v1/gateways", "", ["ip", "interface", "default", "state", "latency_ms", "packet_loss_pct", "checked_at", "serves", "dependents", "observed_at"], gatewayRows],
    ["VLAN", "/api/v1/vlans", "", ["vlan_id", "name", "seen_on", "untagged_if_indexes", "egress_if_indexes", "pvid_if_indexes", "observed_at"], vlanRows],
    ["Vecinos", "/api/v1/neighbors", "limit=50&offset=0", ["address", "interface", "mac", "previous_mac", "mac_changed_at", "router", "present", "reachable", "first_seen", "last_seen"]],
    ["Diferencias con lo esperado", "/api/v1/inventory/drift", "", ["kind", "entity_type", "name", "field", "expected", "actual", "detail", "since", "confirmed"]],
    ["Versiones de la topología", "/api/v1/topology/snapshots", "limit=50&offset=0", ["timestamp", "nodes", "edges", "id"]]
  ] },
  { id: "snmp", name: "SNMP y tráfico", description: "Inventario SNMP, estadísticas y avisos de los dispositivos.", resources: [
    ["Dispositivos SNMP", "/api/v1/snmp/devices", "", ["target_id", "sys_name", "address", "site", "device_type", "vendor", "model", "software_version", "serial_number", "cpu_load_percent", "memory_used_bytes", "memory_total_bytes", "interface_count", "last_success_at", "last_error", "sys_location", "sys_contact", "sys_descr", "tags"]],
    ["Interfaces SNMP", "/api/v1/snmp/interfaces", "", ["target_id", ...PORT_COLUMNS]],
    ["Vecinos LLDP", "/api/v1/snmp/neighbors", "limit=50&offset=0", ["target_id", "local_port", "sys_name", "port_descr", "port_id", "chassis_id", "sys_descr", "observed_at"]],
    ["Ranking de tráfico", "/api/v1/traffic/top", "window=1h&by=avg_bps&limit=20", ["target_id", "device_name", "if_name", "if_index", "avg_bps", "in_bps", "out_bps", "peak_bps", "p95_bps", "volume_bytes", "avg_utilization_pct", "speed_bps", "samples", "last_sample_at"], trafficRow],
    ["Histórico de interfaz", "/api/v1/snmp/interfaces/history", "target_id=&if_index=", ["observed_at", "in_bps", "out_bps", "in_octets", "out_octets", "in_errors", "out_errors"]],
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
    ["Resultados remotos", "/api/v1/agents/results", "limit=50&offset=0", [...REMOTE, ...CHECK_COLUMNS, "received_at"]],
    ["Eventos remotos", "/api/v1/agents/events", "limit=50&offset=0", ["event_ts", ...REMOTE, ...EVENT_COLUMNS, "received_at"], eventRow]
  ] },
  { id: "capacity", name: "Capacidad y SLO", description: "Proyecciones y objetivos de disponibilidad.", resources: [
    ["Capacidad de interfaces", "/api/v1/capacity/interfaces", "", ["device_name", "target_id", "if_index", "if_name", "speed_bps", "current_utilization_pct", ...TREND_COLUMNS], trendRow],
    ["Capacidad de CPU y memoria", "/api/v1/capacity/devices", "", ["device_name", "target_id", "resource", "current_pct", ...TREND_COLUMNS], deviceTrendRows],
    ["SLO", "/api/v1/slo", "entity_id=&target=99.9&window=24h", ["entity_id", "availability_pct", "objective_pct", "budget_used_pct", "burn_status", "rate_1h", "rate_6h", "successful_checks", "total_checks", "excluded_maintenance_checks", "p50_ms", "p95_ms", "p99_ms", "packet_loss_pct", "jitter_ms"], sloRow]
  ] },
  { id: "telegram", name: "Telegram", description: "Envía mensajes y alertas de Alertmanager al canal mediante el bot." },
  { id: "actions", name: "Operaciones", description: "Consultas ad hoc y gestión de incidentes y silencios." },
  { id: "grafana", name: "Grafana", description: "Dashboards de Netwatch en Grafana, dentro del centro de control." },
  { id: "prometheus", name: "Prometheus", description: "Consultas, alertas y targets de Prometheus, dentro del centro de control." }
];

const operations = [
  ["Ping", "POST", "/api/v1/monitor/ping", { target: "", timeout_ms: 2000 }],
  ["Prueba TCP", "POST", "/api/v1/monitor/tcp", { host: "", port: 443, timeout_ms: 2000 }],
  ["Comprobar una entidad ahora", "POST", "/api/v1/checks/run", { entity_id: "" }],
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

// What the API says in English: its fields, its fixed words and why it refuses. What is not here is
// shown as it comes
const COLUMN_NAMES = {
  acknowledged_by: "Lo atiende", actor: "Quién", actual: "Lo que hay", address: "Dirección", admin_status: "Habilitada", agent_id: "Agente", agents: "Agentes",
  availability_diff_pct: "Diferencia de disponibilidad (%)", availability_pct: "Disponibilidad (%)", avg_bps: "Media", avg_latency_ms: "Latencia media (ms)", avg_utilization_pct: "Uso medio (%)",
  basis: "Se basa en", buckets: "Horas con datos", budget_used_pct: "Margen de fallos gastado (%)", buffered: "Pendientes", burn_status: "Ritmo de fallos", bytes: "Bytes", cancelled_at: "Quitado",
  cancelled_by: "Quitado por", chassis_id: "Chasis", checked_at: "Último check", cidr: "Red", confidence: "Confianza", confidence_pct: "Confianza (%)", config_hash: "Configuración", confirmed: "Confirmada",
  consecutive_failures: "Fallos seguidos", cooldown_seconds: "Pausa entre avisos (s)", correlation_id: "Relacionado con", cpu_load_percent: "CPU (%)", created_at: "Creado", created_by: "Creado por",
  current_pct: "Ahora (%)", current_utilization_pct: "Uso ahora (%)", days_high: "Días, como mucho", days_low: "Días, como poco", days_to_threshold: "Días hasta el umbral", decision: "Decisión",
  default: "Predeterminado", dependents: "Dependen de él", description: "Descripción", destination: "Destino", detail: "Detalle", device_id: "Dispositivo", device_name: "Dispositivo", device_type: "Tipo",
  dst: "Destino", edges: "Relaciones", egress_if_indexes: "Puertos que la llevan", enabled: "Activa", ended_at: "Fin", entity_id: "Entidad", entity_type: "Tipo de entidad", error: "Error", event_ts: "Fecha",
  event_type: "Evento", events_received: "Eventos recibidos", evidence: "Evidencia", excluded_maintenance_checks: "En mantenimiento", expected: "Lo esperado", expires_at: "Hasta", explains: "Explica",
  exporter: "Exportador", factor: "Factor", false_positive: "Falso positivo", family: "Familia", feedback_by: "Valorada por", field: "Campo", fires_when: "Salta cuando", firing: "Salta en",
  first_seen: "Visto por primera vez", first_seen_at: "Visto por primera vez", flows: "Flujos", gateway: "Gateway", headroom_pct: "Margen (%)", health: "Estado", hostname: "Nombre", id: "Identificador",
  if_descr: "Descripción", if_index: "Índice", if_name: "Interfaz", ignore_destinations: "Destinos que no cuentan", ignore_ports: "Puertos que no cuentan", ignore_sources: "Orígenes que no cuentan",
  in_bps: "Entrada", in_discards: "Descartes de entrada", in_errors: "Errores de entrada", in_octets: "Contador de entrada", in_utilization_pct: "Uso de entrada (%)", interface: "Interfaz",
  interface_count: "Interfaces", interfaces: "Interfaces", ip: "IP", jitter_ms: "Jitter (ms)", kind: "Tipo", label: "Nombre", last_24h_pct: "Últimas 24 h (%)", last_error: "Último error",
  last_observed_at: "Última muestra", last_result_at: "Último resultado", last_sample_at: "Última muestra", last_seen: "Visto por última vez", last_seen_at: "Visto por última vez",
  last_success_at: "Última respuesta", latency_diff_ms: "Diferencia de latencia (ms)", latency_ms: "Latencia (ms)", local_port: "Puerto local", mac: "MAC", mac_changed_at: "Cambio de MAC", mask: "Máscara",
  memory_hours: "Memoria (h)", memory_total_bytes: "Memoria total", memory_used_bytes: "Memoria usada", metric: "Métrica", model: "Modelo", mtu: "MTU", name: "Nombre", node_type: "Tipo", nodes: "Nodos",
  objective_pct: "Objetivo (%)", observed_at: "Fecha", oper_status: "Enlace", out_bps: "Salida", out_discards: "Descartes de salida", out_errors: "Errores de salida", out_octets: "Contador de salida",
  out_utilization_pct: "Uso de salida (%)", p50_ms: "p50 (ms)", p95_bps: "p95", p95_latency_ms: "p95 (ms)", p95_ms: "p95 (ms)", p99_ms: "p99 (ms)", packet_loss_pct: "Pérdida (%)", packets: "Paquetes",
  peak_bps: "Máximo", port: "Puerto", port_descr: "Descripción del puerto", port_id: "Puerto", present: "Presente", previous_mac: "MAC anterior", property: "Propiedad", protocol: "Protocolo",
  provenance: "Origen", pvid: "VLAN del puerto", pvid_if_indexes: "Puertos que la usan sin etiqueta", r2: "Ajuste (R²)", rate_1h: "En 1 h (veces lo sostenible)", rate_6h: "En 6 h (veces lo sostenible)",
  reachable: "Responde", reason: "Motivo", received_at: "Recibido", recurrence: "Se repite", registered_at: "Registrado", relation: "Relación", resolve_after_seconds: "Acaba tras (s)",
  resolved_at: "Resuelto", resolved_by: "Resuelto por", resource: "Recurso", results_received: "Resultados recibidos", router: "Router", rule_id: "Regla", samples: "Muestras", scope: "Alcance",
  seen_on: "Visto en", serial_number: "Número de serie", serves: "Da servicio a", service: "Servicio", severity: "Gravedad", share_pct: "Parte del total (%)", silenced: "Silenciado", since: "Desde",
  site: "Sitio", site_id: "Sitio", slope_per_day: "Crece al día (puntos)", software_version: "Versión de software", source: "Origen", sources: "Orígenes", speed_bps: "Velocidad", src: "Origen",
  started_at: "Inicio", starts_at: "Desde", state: "Estado", status: "Estado", subnet: "Subred", success: "Correcto", successful_checks: "Checks correctos", summary: "Resumen", sys_contact: "Contacto",
  sys_descr: "Descripción", sys_location: "Ubicación", sys_name: "Nombre", tag: "Etiqueta", tags: "Etiquetas", target: "Destino", target_id: "Dispositivo", threshold: "Umbral", threshold_pct: "Umbral (%)",
  timestamp: "Fecha", title: "Incidente", topology_nodes: "Nodos de su red", total_checks: "Checks", trap_name: "Aviso", trap_oid: "OID", type: "Tipo", untagged_if_indexes: "Puertos sin etiquetar",
  up: "Responde", uptime_ticks: "Encendido (centésimas)", usual: "Lo habitual", value: "Valor", varbinds: "Datos", vendor: "Fabricante", version: "Versión", vlan_id: "VLAN", volume_bytes: "Volumen"
};
const VALUE_NAMES = {
  acknowledged: "atendido", alert: "alerta", anomaly: "anomalía", anomaly_detected: "anomalía", cancelled: "cancelado", change: "un cambio", check_completed: "responde otra vez", check_failed: "no responde",
  check_state_change: "cambio de estado", closed: "cerrado", collector: "colector", collector_error: "fallo de un trabajo", collector_recovered: "trabajo recuperado", config_change: "cambio en la red",
  connected_to: "conectado a", connection_rate: "muchas conexiones", contains: "contiene", correlated: "coincidencia", critical: "crítica", degraded: "fallando", depends_on: "depende de",
  device: "dispositivo", different: "distinto", dormant: "en espera", down: "caído", drift: "deriva", event: "evento", expired: "caducado", fast_burn: "muy rápido", firing: "activo", gateway_of: "gateway de",
  growing: "creciendo", incident: "incidente", info: "informativa", insufficient_data: "faltan datos", interface: "interfaz", inventory_drift: "inventario distinto", inventory_restored: "inventario correcto",
  cpu: "CPU", job: "trabajo", l2_adjacency: "vecino de", linear: "lineal", lowerlayerdown: "sin su interfaz base", memory: "memoria", missing: "falta", new_destinations: "muchos destinos", notpresent: "ausente", observed: "sus checks", offline: "caído",
  ok: "bien", online: "bien", open: "abierto", packet_capture: "captura de paquetes", partial: "en parte", pattern_break: "fuera de su patrón", pending: "pendiente", port_scan: "escaneo de puertos",
  resolved: "resuelto", route_changed: "cambio de ruta", routes_through: "sale por", saturated: "lleno", scheduler: "planificador", service: "servicio", silence: "silencio", slow_burn: "rápido",
  snmp_trap: "aviso SNMP", spike: "pico", stale: "sin noticias", subnet: "subred", system: "sistema", testing: "en pruebas", threshold_breached: "umbral superado", threshold_recovered: "umbral recuperado",
  topology_changed: "cambio en la red", unexpected: "no esperado", unknown: "sin datos", unverified: "sin comprobar", up: "activo", volume: "mucho volumen", warning: "aviso", weekly: "semanal"
};
const REFUSALS = { Unauthorized: "hace falta un token válido", Forbidden: "tu token no tiene permiso para esto" };
// How IF-MIB numbers the state of a port
const PORT_STATES = [null, "up", "down", "testing", "unknown", "dormant", "notPresent", "lowerLayerDown"];
const named = (names, key) => Object.hasOwn(names, key) ? names[key] : key;
const word = (value) => { const key = String(value).toLowerCase(); return Object.hasOwn(VALUE_NAMES, key) ? VALUE_NAMES[key] : String(value); };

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
let lately = null;              // what that view has read in the last minute, for its automatic query
let generation = 0;
let reading = new AbortController(); // of what the current page is asking for
let refreshing = 0;             // how many of its queries have no answer yet
let readAt = "";                // the time of the last one that went well
let token = "";
let tokenHeader = "Authorization";
let session = 0;                // another one with each token: see forgetSession
let folds = true;               // the panel of the token, once it works and if the screen is small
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

// A screen reader says again what is written again, although it is the same
function say(id, text) {
  if ($(id).textContent !== text) $(id).textContent = text;
  $(id).hidden = !text;
}

// What an action answers stays until the next one: the automatic query does not take it away, and says
// what it has to say somewhere else. The window of an incident covers the page, so there it is said too.
// Whoever does the same again is answered again. With the name of an action, it takes the place of what that
// one had said, and leaves what others have said meanwhile
const notices = new Map();
function showNotice(message, name = "") {
  if (!name) notices.clear();
  notices.set(name, message);
  const all = [...notices.values()].filter(Boolean).join("\n");
  [["notice", all], ["incident-notice", $("incident").open ? all : ""]].forEach(([id, text]) => {
    $(id).textContent = "";
    say(id, text);
  });
}

// What is on the screen could not be read again. The automatic query does not repeat it each time
function sayStale(id, error, automatic, what = "No se pudo actualizar; los datos visibles pueden estar desactualizados") {
  if (!automatic) say(id, "");
  say(id, `${what}: ${error.message}`);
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

// Why there is no answer, which the browser says in its own words. What was to be changed may have been
const noAnswer = (why, changes = false) => Object.assign(new Error(why), { unsure: changes });

async function answered(work, changes) {
  try { return await work; } catch (error) {
    if (error.name === "AbortError") throw error; // nobody waits for it any more
    throw noAnswer(error.name === "TimeoutError" ? "el servidor no ha contestado a tiempo" : "no hay conexión con el servidor", changes);
  }
}

async function request(path, method = "GET", body, signal) {
  const changes = method !== "GET" && !path.endsWith("?dry_run=true");
  const response = await answered(send(path, method, body, undefined, signal), changes);
  const text = await answered(response.text(), changes);
  let result;
  try { result = JSON.parse(text); } catch { throw noAnswer(`respuesta no válida (${response.status}): ${text.slice(0, 200)}`, changes); }
  if (!response.ok || (result && typeof result === "object" && result.error)) {
    const why = display(result.error || result.message || result);
    // 504: the one that is behind, Telegram or the server of a proxy, has not answered
    throw Object.assign(new Error(`HTTP ${response.status}: ${named(REFUSALS, why)}`), { status: response.status, unsure: changes && response.status === 504 });
  }
  return result;
}

const DOWNLOAD_MS = 300000;

// A link cannot carry the token: the file is read here and handed to the browser
async function download(path, name) {
  const response = await answered(send(path, "GET", undefined, DOWNLOAD_MS));
  if (!response.ok) throw new Error(`HTTP ${response.status}: ${named(REFUSALS, (await response.json().catch(() => ({}))).error || "no se ha podido descargar")}`);
  const link = element("a");
  link.href = URL.createObjectURL(await answered(response.blob()));
  link.download = name;
  link.click();
  setTimeout(() => URL.revokeObjectURL(link.href), 60000);
}

// What a button does or, without a text for that, what it says
const nameOf = (node) => node.getAttribute("aria-label") || node.getAttribute("href") || node.textContent;
const rowOf = (node) => node.closest("[data-id]")?.dataset.id;
// Two incidents can have the same title, and their buttons say the same
const keyOf = (node) => JSON.stringify([rowOf(node), nameOf(node)]);
const listOf = (node) => node.closest(".table-wrap");
const working = new Set();      // the buttons (keyOf) whose request has no answer yet

function tellFailure(error, name) {
  showNotice(error.unsure ? `No se sabe si «${name}» se ha hecho: ${error.message}` : `«${name}» no se ha podido hacer: ${error.message}`, name);
}

// What a button asks for, once at a time. If the token changes meanwhile, nobody sees the answer
async function act(button, work, done, failed = tellFailure) {
  const mine = session, name = nameOf(button), key = keyOf(button), list = listOf(button), focused = document.activeElement === button;
  let result, problem;
  showNotice("");
  working.add(key);
  button.disabled = true; // which takes the focus from it
  try { result = await work(); } catch (error) { problem = error; }
  working.delete(key);
  // It may have been painted again
  document.querySelectorAll("main button").forEach((one) => { if (keyOf(one) === key) one.disabled = false; });
  if (focused && document.activeElement === document.body) focusOn(key, list);
  if (mine !== session) return;
  await (problem ? failed(problem, name) : done(result));
}

// For what changes something: its button waits until that has been read. Also if it could not be done, as
// somebody else may have done it. What could not be read says so by itself. `done` returns whether it has
// told how it went
function change(button, work, done) {
  const mine = session, name = nameOf(button);
  let made = false, told = false, old = false;
  return act(button, async () => {
    try {
      const result = await work();
      made = true;
      if (mine === session) told = done?.(result);
    } catch (error) { if (mine === session) tellFailure(error, name); }
    if (mine === session) old = await reread();
  }, () => {
    if (made && old && !told) showNotice(`«${name}» se ha hecho.`, name);
  });
}

function actionButton(label, name, onClick, style = "small") {
  const button = element("button", style, label);
  button.type = "button";
  button.setAttribute("aria-label", name);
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
  const time = row.time_to_threshold || {}, { model } = row.fit || {};
  return { ...row, ...row.fit, model: model && word(model), days_to_threshold: time.days, days_low: time.days_low, days_high: time.days_high };
}

function deviceTrendRows({ target_id, device_name, resources }) {
  return resources.map((resource) => ({ target_id, device_name, ...trendRow(resource), resource: word(resource.resource) }));
}

const WEEKDAYS = { mon: "lunes", tue: "martes", wed: "miércoles", thu: "jueves", fri: "viernes", sat: "sábado", sun: "domingo" };

// When a silence that comes back is in force: "martes (2.º del mes) a las 22:00, 180 minutos (Europe/Madrid)"
function recurrenceText({ days = [], weeks_of_month: weeks = [], days_of_month: dates = [], start, duration_minutes: minutes, timezone = "UTC" }) {
  const which = weeks.map((week) => week < 0 ? "último" : `${week}.º`).join(", ");
  const when = dates.length ? `día ${dates.join(", ")} de cada mes` : days.map((day) => named(WEEKDAYS, day)).join(", ") + (which && ` (${which} del mes)`);
  return `${when} a las ${start}, ${minutes} minutos (${timezone})`;
}

// What there is in an object, without what it leaves empty: "target: db · error: timeout"
function facts(value) {
  return Object.entries(value).flatMap(([key, item]) => {
    if (item === null || item === "" || item?.length === 0) return [];
    if (Array.isArray(item)) return [`${key}: ${item.slice(0, 5).map(display).join(", ")}${item.length > 5 ? ` y ${item.length - 5} más` : ""}`];
    return typeof item === "object" ? facts(item) : [`${key}: ${typeof item === "number" ? formatNumber("", item) : item}`];
  });
}

// Those of this instance have their evidence as text, and those of an agent as an object
function eventRow(event) {
  let { evidence } = event;
  try { if (typeof evidence === "string") evidence = JSON.parse(evidence); } catch { return event; }
  return { ...event, evidence: evidence && typeof evidence === "object" ? facts(evidence).join(" · ") : evidence };
}

function trafficRow({ inbound, outbound, total, ...row }) {
  return { ...row, ...total, in_bps: inbound.avg_bps, out_bps: outbound.avg_bps };
}

function sloRow({ report: { availability, error_budget: budget, latency_ms: latency, ...row }, burn }) {
  const percent = (share) => share == null ? null : 100 * share;
  return {
    ...row, ...burn, burn_status: burn.status, availability_pct: percent(availability), objective_pct: percent(budget?.target),
    budget_used_pct: percent(budget?.consumed_ratio), p50_ms: latency?.p50, p95_ms: latency?.p95, p99_ms: latency?.p99
  };
}

// ---- Cell formatting -------------------------------------------------------

const toneByValue = {
  ok: ["true", "up", "online", "ok", "resolved", "closed", "success", "active", "sent"],
  warn: ["warning", "degraded", "acknowledged", "pending", "expired", "stale", "partial", "growing", "slow_burn"],
  bad: ["false", "down", "offline", "critical", "open", "firing", "error", "failed", "cancelled", "saturated", "fast_burn"]
};
const badgeKeys = /^(state|status|severity|success|present|forwarded|enabled|up|scope|oper_status|admin_status|burn_status)$/;
const wordKeys = /^(kind|type|basis|node_type|entity_type|event_type)$/;
const dateKeys = /(_at|_ts|timestamp|last_seen|first_seen|observed|_time|since)$/;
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

// Two decimals, never rounded up: with a failure, the availability is not 100 %
function floored(value) {
  return Math.floor(value * 100 + 1e-6) / 100;
}

// 1500000 bps is shown as 1.5 Mbps; the exact number is in the title of the cell.
function formatNumber(key, value) {
  if (key.startsWith("availability")) value = floored(value);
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
  if (key === "health") { const [name, colour] = HEALTH[value]; cell.append(element("span", `badge ${colour}`.trim(), name)); return; }
  if (key === "recurrence") { cell.textContent = recurrenceText(value); return; }
  if (key === "oper_status") value = PORT_STATES[value] ?? value;
  if (key === "admin_status") value = value === 1;
  if (typeof value === "boolean") { cell.append(element("span", `badge ${tone(value)}`.trim(), value ? "sí" : "no")); return; }
  if ((badgeKeys.test(key) || wordKeys.test(key)) && typeof value !== "object") {
    const said = element("span", badgeKeys.test(key) ? `badge ${tone(value)}`.trim() : "", word(value));
    if (said.textContent !== String(value)) said.title = value; // as the filters call it
    cell.append(said);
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
  if (!scrolls) {
    if (container !== document.activeElement) ["tabindex", "role", "aria-label"].forEach((name) => container.removeAttribute(name));
    return;
  }
  container.tabIndex = 0;
  container.setAttribute("role", "region");
  const before = container.previousElementSibling;
  container.setAttribute("aria-label", (before?.matches("h2, h3") ? before : container.closest(".card").querySelector("h2, h3")).textContent);
}

// What is the same is not painted again: every 15 seconds, whoever is looking at it would lose the
// selection, the focus and the cursor of a chart
const painted = new WeakMap();

function repaint(container, data, paint) {
  const now = JSON.stringify([data]);
  if (container.hasChildNodes() && painted.get(container) === now) return;
  const { scrollTop, scrollLeft } = container, focused = document.activeElement;
  const held = focused !== container && container.contains(focused) ? keyOf(focused) : null;
  container.replaceChildren();
  paint();
  container.querySelectorAll("button").forEach((button) => { if (working.has(keyOf(button))) button.disabled = true; });
  painted.set(container, now);
  container.scrollTo(scrollLeft, scrollTop);
  if (held !== null) focusOn(held, container);
}

// Where the focus was, in a list or out of any, that may have been painted again. If it is not there, its
// row, and without it the title of the window or the list: in the place of a button, whoever was about to
// press it would press the one that does the opposite
function focusOn(key, list) {
  const place = $("incident").open ? $("incident") : list || document.querySelector("main"), [row] = JSON.parse(key);
  const seen = (nodes) => [...place.querySelectorAll(nodes)].filter((one) => !one.closest("[hidden]"));
  const node = seen("a, button:enabled, [tabindex]").find((one) => keyOf(one) === key)
    || seen("tr[data-id]").find((one) => row && one.dataset.id === row) || ($("incident").open ? $("incident-title") : list);
  if (!node) return;
  if (node.tabIndex < 0) node.tabIndex = -1; // or it does not take it
  node.focus({ preventScroll: true });
}

const UNREAD = "No se ha podido leer.";

// Without rows (null) it could not be read, which is not the same as having none. actions(row) are
// the buttons of a row; opens(row, button) is what its title does
function table(container, rows, columns, { actions, opens, empty = "Sin datos para esta consulta." } = {}) {
  repaint(container, [rows, columns, empty], () => {
    if (!rows?.length) {
      container.append(element("p", "empty", rows ? empty : UNREAD));
      return;
    }
    const objects = rows.map((row) => row && typeof row === "object" && !Array.isArray(row) ? row : { valor: row });
    const present = new Set(objects.flatMap(Object.keys));
    const keys = columns ? columns.filter((key) => present.has(key)) : [...present];
    const result = document.createElement("table");
    const head = result.createTHead().insertRow();
    const header = (name) => { const th = element("th", "", name); th.scope = "col"; head.append(th); return th; };
    keys.forEach((key) => { header(named(COLUMN_NAMES, key)).title = key; }); // as the filters call it
    if (actions) header("Acciones");
    const body = result.createTBody();
    objects.forEach((object) => {
      const row = body.insertRow();
      row.dataset.id = object.id ?? object.entity_id ?? "";
      keys.forEach((key) => {
        const cell = row.insertCell(), value = object[key];
        if (opens && key === "title") { cell.append(actionButton(value, `Ver el incidente «${value}»`, (button) => opens(object, button), "link")); return; }
        // What an agent sends has the ids of its own network
        if (!entityKeys.test(key) || !value || "agent_id" in object) { fillCell(cell, key, value); return; }
        const link = element("a", "", value);
        link.href = detailAddress(value);
        cell.append(link);
      });
      if (!actions) return;
      const cell = row.insertCell();
      cell.className = "cell-actions";
      cell.append(...actions(object));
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

function percentage(value) {
  return value == null ? null : `${floored(value).toLocaleString(undefined, { maximumFractionDigits: 2 })} %`;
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
    const title = svgElement("title"); title.textContent = `${edge.source} → ${edge.target}: ${word(edge.edge_type)} (${edge.provenance})`; line.append(title); svg.append(line);
  });
  const colors = { online: "#45d6b3", degraded: "#e9b55b", offline: "#f07878", unknown: "#8397a7" };
  nodes.forEach((node) => {
    const pos = positions.get(node.id);
    const group = svgElement("g", { class: "node", tabindex: 0, role: "button", "aria-label": `${node.label} (${word(node.node_type)})`, "data-id": node.id });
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

// What has been asked for and what has been said were of the page, or of the token, of before
function leavePage() {
  supersede();
  wanted = null;
  $("incident").close();
  showNotice("");
  ["stale", "incident-stale"].forEach((id) => say(id, ""));
  showConnection("Sin consultar"); // some pages ask for nothing
}

// What is on the screen from now on has not been read yet
function forgetTime() {
  readAt = "";
  $("updated").textContent = "";
}

// Shows a page. `name` and `query` are those of one of its resources; without them, the first one
function setCategory(category, name, query) {
  if (category !== current) forgetTime();
  current = category;
  leavePage();
  document.querySelectorAll("nav button").forEach((button) => {
    const active = button.dataset.id === category.id;
    button.classList.toggle("active", active);
    if (active) button.setAttribute("aria-current", "page"); else button.removeAttribute("aria-current");
    if (active) $("navigation").scrollLeft = button.offsetLeft - 60; // in a phone they are in one line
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
  if (page === "detail") {
    $("detail-entity").value = entity;
    if ($("detail-body").dataset.entity !== entity) leaveEntity();
  }
  refresh();
}

// Until there is an answer about the new one, what is on the screen is of another entity, and so is the
// silence that was half written
function leaveEntity() {
  ["detail-body", "detail-list"].forEach((id) => { $(id).hidden = true; });
  $("silence-form").reset();
  forgetTime();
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
  $("table-filter").value = "";
  clearData();
  supersede();
}

function clearData() {
  ["data-result", "data-meta", "history-chart", "compare-chart"].forEach((id) => $(id).replaceChildren());
  updatePager(null);
  forgetTime();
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
  const words = typeof value === "string" && !/^\d/.test(value); // a number is read from further away
  card.append(element("span", "", name), element("strong", words ? "word" : "", display(value)), element("small", "", label));
  return card;
}

// The answers and what went wrong, both in the order of the urls; null for what there is not
async function requestAll(urls) {
  const results = await Promise.allSettled(urls.map(read));
  const failures = results.map((result) => result.reason || null);
  return { answers: results.map((result) => result.value ?? null), failures, errors: failures.filter(Boolean) };
}

// How netwatch itself is: if it does not work, the rest is worth nothing
function ownCard(overview, error) {
  if (!overview) return error.status ? ["Netwatch", "responde", "El aviso de arriba dice qué falla", "warn"] : ["Netwatch", "sin conexión", "No contesta", "alert"];
  const { storage, failing_jobs: jobs, silent_agents: agents } = overview;
  if (storage) return ["Netwatch", "no puede guardar", `Desde ${formatDate(storage.failing_since)}: ${storage.error}. Lo demás es de antes.`, "alert"];
  if (jobs.length) return ["Netwatch", "con fallos", `No terminan bien: ${jobs.join(", ")}`, "alert"];
  if (agents.length) return ["Netwatch", "bien", `Sin noticias de otros sitios: ${agents.map((agent) => agent.site_id).join(", ")}`, "warn"];
  return ["Netwatch", "bien", "Mide y guarda", "good"];
}

async function refreshOverview(version) {
  const { answers: [overview, checks], failures, errors } = await requestAll(["/api/v1/overview?limit=100", "/api/v1/checks?limit=50"]);
  if (version !== generation) return [];
  const count = (...which) => overview?.health.filter(({ health }) => which.includes(health)).reduce((sum, one) => sum + one.count, 0);
  const card = (name, value, label, some, none = "") => [name, value, overview ? label : UNREAD, !overview ? "" : value > 0 ? some : none];
  const down = count("down"), unwell = count("failing", "recovering", "degraded"), unknown = count("unknown");
  const watched = overview?.entities.total, incidents = overview?.incidents;
  // That nothing fails is only good news if everything has been looked at just now
  const fresh = overview && !overview.storage && !overview.failing_jobs.length, sure = fresh && watched && !unknown;
  drawCards($("summary"), [
    card("Caídos", down, "No responden", "alert", sure ? "good" : ""),
    card("Con problemas", unwell, "Han fallado, se recuperan o tienen un incidente", "warn"),
    card("Sin datos recientes", unknown, "Se deberían comprobar y no hay resultados", "warn"),
    card("Bien", count("up"), `De ${watched} que se comprueban`, ""),
    card("Sin atender", incidents?.open, `De ${incidents?.total} incidentes en curso`, "alert"),
    ownCard(overview, failures[0])
  ]);
  // Without the columns that would have nothing
  const told = (one) => Object.fromEntries(Object.entries(one).filter(([, value]) => value !== null && value !== false));
  const troubled = overview?.entities.items.filter(({ health }) => health !== "up")
    .map(({ id, since, ...more }) => told({ entity_id: id, since: lasts(more.health) ? since : null, ...more }));
  table($("troubled"), troubled, ["entity_id", "name", "health", "since", "error", "protocol", "checked_at", "silenced"], {
    empty: !watched ? "Todavía no se comprueba nada: añade checks en synthetic_checks o dispositivos en snmp.targets."
      : fresh ? `Todo lo que se comprueba responde (${watched}).` : `Según los últimos resultados guardados, no falla nada (${watched}).`
  });
  const more = overview ? down + unwell + unknown - troubled.length : 0;
  $("troubled-more").textContent = more ? `Hay ${more} más: están en la lista de Detalle.` : "";
  table($("ongoing"), incidents?.items.map(told), ["title", "severity", "state", "entity_id", "created_at", "acknowledged_by"], { ...INCIDENT_ROWS, empty: "No hay ningún incidente en curso." });
  lineChart($("latency-chart"), checks?.items.toReversed().map(latencyPoint), "ms", "Latencia de los últimos checks");
  loadObservability().then(renderServiceTiles); // non-fatal: never adds to errors
  return errors;
}

// ---- What can be done with what a row shows ------------------------------------

const INCIDENT_CHANGES = {
  open: [["Reconocer", "acknowledge"], ["Resolver", "resolve"]], acknowledged: [["Resolver", "resolve"]], resolved: [["Cerrar", "close"]]
};
const incidentPath = (id) => `/api/v1/incidents/${encodeURIComponent(id)}`;

function incidentButtons(incident) {
  const { id, title, entity_id: about, created_at: since } = incident;
  return (INCIDENT_CHANGES[incident.state] || []).map(([label, action]) => actionButton(label, `${label} el incidente «${title}»`, (button) => {
    const reason = prompt(`${label} el incidente «${title}»${about ? ` de ${about}` : ""}, abierto desde ${formatDate(since)}. Motivo (opcional):`, "");
    if (reason !== null) changeIncident(button, id, action, reason.trim() ? { reason: reason.trim() } : {});
  }));
}

const changeIncident = (button, id, action, body) => change(button, () => request(`${incidentPath(id)}/${action}`, "POST", body));

async function loadIncident(id, ask = request) {
  const [incident, causes] = await Promise.allSettled([ask(incidentPath(id)), ask(`${incidentPath(id)}/hypotheses`)]);
  if (incident.status === "rejected") throw incident.reason;
  // Two incidents can have the same causes, and what is the same is not painted again: its buttons would be of the other one
  return { incident: incident.value, causes: causes.value && rowsOf(causes.value).map((cause) => ({ ...hypothesisRow(cause), incident: id })), problem: causes.reason };
}

let wanted = null; // the incident that has been asked for last, unless another page has been opened since

function openIncident({ id }, button) {
  const key = keyOf(button), list = listOf(button);
  wanted = id;
  act(button, () => loadIncident(id), (loaded) => {
    if (wanted !== id) return;
    $("incident").showModal(); // before painting it, which needs its size
    say("incident-stale", "");
    showIncident(loaded);
    $("incident").addEventListener("close", () => focusOn(key, list), { once: true });
  });
}

// Its window covers the page, and is read again with it: also when somebody has changed something in it.
// Says whether something of what it shows is old
async function refreshIncident(version, automatic) {
  const { open, dataset: { id } } = $("incident");
  const shown = () => version === generation && $("incident").open && $("incident").dataset.id === id;
  if (!open) return false;
  try {
    const now = await loadIncident(id, read);
    if (!shown()) return false;
    showIncident(now, true);
    if (now.problem) sayStale("incident-stale", now.problem, automatic, "No se han podido leer las causas, que pueden ser las de antes");
    else say("incident-stale", "");
    return Boolean(now.problem);
  } catch (error) {
    if (!shown()) return false;
    sayStale("incident-stale", error, automatic);
    return true;
  }
}

function showIncident({ incident, causes }, again = false) {
  const { id, title, severity, state, entity_id: about, description, transitions, created_at: since } = incident, actions = $("incident-actions");
  $("incident").dataset.id = id;
  say("incident-title", title);
  repaint($("incident-facts"), [severity, state, about, since], () => {
    const facts = element("span"), link = element("a", "", about);
    link.href = detailAddress(about);
    link.addEventListener("click", () => $("incident").close());
    fillCell(facts, "severity", severity);
    fillCell(facts, "state", state);
    $("incident-facts").append(facts, " ", link, ` · desde ${formatDate(since)}`);
  });
  say("incident-description", description || "");
  repaint(actions, incident, () => actions.append(...incidentButtons(incident), actionButton("Descargar el informe", `Descargar el informe del incidente «${title}»`,
    (button) => act(button, () => download(`${incidentPath(id)}/report?format=markdown`, `incidente-${id}.md`), () => {}))));
  if (causes || !again) table($("incident-causes"), causes, ["summary", "confidence_pct", "basis", "explains", "decision"], {
    empty: "No se ha encontrado ninguna.",
    actions: (cause) => [["Confirmar", true], ["Descartar", false]]
      .filter(([, confirmed]) => !cause.confirmed_by || cause.confirmed !== confirmed)
      .map(([label, confirmed]) => actionButton(label, `${label} la causa «${cause.summary}»`,
        (button) => changeIncident(button, cause.incident, "hypothesis/confirm", { hypothesis_id: cause.id, confirmed })))
  });
  const history = transitions.map(({ timestamp, to, actor, reason }) => ({ timestamp, state: to, actor, reason }));
  table($("incident-history"), history, null, { empty: "Nadie ha hecho nada todavía." });
}

// What a silence covers: all that it says has to match
function covered({ entity_id: id, entity_type: type, subnet, tag }) {
  return [id, type && `tipo ${word(type)}`, subnet && `red ${subnet}`, tag && `etiqueta ${tag}`].filter(Boolean).join(", ");
}

function silenceButtons(silence) {
  const { id, reason, recurrence, expires_at: until } = silence;
  if (silence.cancelled_at || Date.parse(until) <= Date.now()) return [];
  return [actionButton("Quitar", `Quitar el silencio «${reason}»`, (button) => {
    const whole = recurrence ? ` Se quita entero, no solo esta vez: ${recurrenceText(recurrence)}.` : "";
    if (confirm(`¿Quitar el silencio «${reason}» (${covered(silence)}), puesto hasta ${formatDate(until)}?${whole} Lo que haya fallado mientras tanto se avisará.`)) {
      change(button, () => request(`/api/v1/silences/${encodeURIComponent(id)}`, "DELETE"));
    }
  })];
}

function anomalyButtons(anomaly) {
  if (anomaly.false_positive) return [];
  const which = `«${anomaly.description}» de ${anomaly.entity_id}`;
  return [actionButton("Falso positivo", `Falso positivo: ${which}`, (button) => {
    if (confirm(`¿Marcar como falso positivo ${which}, desde ${formatDate(anomaly.started_at)}? No se volverá a avisar de ella en 30 días.`)) {
      change(button, () => request(`/api/v1/anomalies/${encodeURIComponent(anomaly.id)}/feedback`, "POST", { false_positive: true }));
    }
  })];
}

const INCIDENT_ROWS = { actions: incidentButtons, opens: openIncident };
// By the path of the resource
const ROWS = { "/api/v1/incidents": INCIDENT_ROWS, "/api/v1/silences": { actions: silenceButtons }, "/api/v1/anomalies": { actions: anomalyButtons } };

// What the views have painted with the data of a session, and what was there before it
const SESSION_DATA = ["summary", "troubled", "troubled-more", "ongoing", "latency-chart", "incident-title", "incident-facts", "incident-description",
  "incident-actions", "incident-causes", "incident-history", "detail-silences", "service-tiles", "topology-graph", "topology-source", "data-result",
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
  leavePage();
  forgetTime();
  SESSION_DATA.forEach((id) => $(id).replaceChildren());
  initial.forEach((_, id) => restore(id));
  ["cap-form", "silence-form"].forEach((id) => $(id).reset());
  ["topology-open", "topology-source-label", "cap-form", "detail-check"].forEach((id) => { $(id).hidden = true; });
  lately = null;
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
const lasts = (health) => ["down", "failing"].includes(health); // `since` is of this; of the others, of their last outage
// What the topology says of what nobody checks, in the same words
const TOPOLOGY_HEALTH = { online: "up", degraded: "failing", offline: "down" };
const healthOfNode = (node) => TOPOLOGY_HEALTH[node.state] || "unknown";

// The state of an entity as it is now if it is checked or, if it is not, as the topology says. While
// nothing can be stored (`storage`), it is how it was
function stateCard(checked, node, storage) {
  if (!checked && !node) return ["Estado", null, "Nadie lo comprueba"];
  const { health, since, checked_at: at, error, silenced } = checked || { health: healthOfNode(node) }, [name, tone] = HEALTH[health];
  const facts = !checked ? ["Según la topología"]
    : [lasts(health) ? `Desde ${formatDate(since)}` : at ? `Último check: ${formatDate(at)}` : "Todavía sin checks", error, silenced && "silenciado"];
  if (storage) facts.push("Netwatch no puede guardar: es de antes");
  return ["Estado", name, facts.filter(Boolean).join(" · "), { ok: storage ? "" : "good", warn: "warn", bad: "alert" }[tone]];
}

const PERIOD_HOURS = { "24h": 24, "7d": 7 * 24, "30d": 30 * 24 };

// The automatic query asks how everything is. The rest, which is most of it, only if the entity has news, or
// after a minute: with all of it every 15 seconds, two of these pages took what `rate_limit` allows
async function refreshDetail(version, automatic) {
  const about = entity ? `&entity_id=${encodeURIComponent(entity)}` : "";
  const period = $("detail-window").value;
  const since = new Date(Date.now() - PERIOD_HOURS[period] * 3600000).toISOString();
  const states = ["/api/v1/overview?limit=500"], urls = ["/api/v1/topology", `/api/v1/checks?limit=200${about}`];
  if (entity) {
    states.push(`/api/v1/overview?limit=50${about}`);
    urls.push(`/api/v1/slo?target=99.9&window=${period}${about}`, `/api/v1/incidents?limit=50${about}`,
      `/api/v1/anomalies?limit=50${about}`, `/api/v1/timeline?limit=50&since=${since}${about}`, "/api/v1/silences?active=true&limit=500");
  }
  if (!automatic || Date.now() - lately?.at > 55000) lately = null;
  const { answers: [overview, own], errors } = await requestAll(states);
  if (version !== generation) return [];
  const state = own && JSON.stringify({ ...own, now: null }), same = lately?.state === state ? lately : null;
  // After it, and not at once: what is older than the state that is kept with it would not be read again
  const rest = same || await requestAll(urls);
  if (version !== generation) return [];
  const [topology, checks, slo, incidents, anomalies, timeline, silences] = rest.answers;
  errors.push(...rest.errors);
  const nodes = new Map((topology?.nodes || []).map((node) => [node.id, node]));
  const results = checks?.items || [];
  const byId = (view) => new Map(view?.entities.items.toReversed().map((one) => [one.id, one])); // of two with the same id, the worst
  const checked = byId(overview), itself = byId(own).get(entity);
  // The topology is of its last discovery: it only counts for what nobody checks, if that is known
  const healthNow = (node) => overview && (checked.get(node.id)?.health || healthOfNode(node));
  const known = [...nodes.values()].map((node) => ({ entity_id: node.id, label: node.label, node_type: node.node_type, health: healthNow(node) }));
  new Map([...results.map((check) => [check.entity_id, check]), ...checked]).forEach(({ target, entity_type, health }, id) => {
    if (!nodes.has(id)) known.push({ entity_id: id, label: target, node_type: entity_type, health });
  });
  const suggestions = $("detail-entities");
  if (document.activeElement !== $("detail-entity") || !suggestions.options.length) { // not while choosing
    suggestions.replaceChildren();
    known.forEach(({ entity_id: id, label }) => option(suggestions, label, id));
  }
  $("detail-list").hidden = entity !== "";
  $("detail-body").hidden = entity === "";
  if (!entity) { table($("detail-known"), known.length || topology ? known : null, ["entity_id", "label", "node_type", "health"]); return errors; }

  if ($("detail-body").dataset.entity !== entity) { // these two are asked for later
    $("detail-resources").replaceChildren();
    $("detail-interfaces").replaceChildren();
    // Each one has its button, and that of another may still be waiting
    const button = $("detail-check");
    button.hidden = true;
    button.setAttribute("aria-label", `Comprobar ahora «${entity}»`);
    button.disabled = working.has(keyOf(button));
    $("detail-body").dataset.entity = entity;
  }
  if (own) $("detail-check").hidden = !itself; // only what is checked here
  const node = nodes.get(entity);
  $("detail-name").textContent = node?.label || entity;
  $("detail-kind").textContent = node ? `${word(node.node_type)} · ${entity}` : !topology || !checks ? ""
    : results.length ? "No está en la topología." : "No está en la topología ni tiene checks guardados: revisa el identificador.";
  const { report } = slo || {}, latency = report?.latency_ms;
  const underway = own?.incidents.total, unusual = own?.anomalies; // the lists only have the last ones
  drawCards($("detail-summary"), [
    own ? stateCard(itself, node, own.storage) : ["Estado", null, UNREAD],
    ["Disponibilidad", percentage(report?.availability == null ? null : 100 * report.availability), report ? `${report.successful_checks} de ${report.total_checks} checks` : UNREAD],
    ["Latencia p95", latency ? milliseconds(latency.p95) : null, latency ? `p50 ${milliseconds(latency.p50)} · p99 ${milliseconds(latency.p99)}` : report ? "Sin medidas" : UNREAD],
    ["Pérdida de paquetes", percentage(report?.packet_loss_pct), !report ? UNREAD : report.jitter_ms == null ? "De los checks ICMP" : `Jitter ${milliseconds(report.jitter_ms)}`, report?.packet_loss_pct > 0 ? "alert" : ""],
    ["Incidentes en curso", underway, !own ? UNREAD : incidents ? `${incidents.total} en total` : "", underway > 0 ? "alert" : ""],
    ["Anomalías en curso", unusual, !own ? UNREAD : anomalies ? `${anomalies.total} en total` : "", unusual > 0 ? "alert" : ""]
  ]);
  const protocols = new Map();
  results.slice().reverse().forEach((check) => protocols.set(check.protocol, [...(protocols.get(check.protocol) || []), check]));
  drawCharts($("detail-latency"), checks && [...protocols].map(([protocol, list]) => [`Latencia ${protocol}`, list.map(latencyPoint), "ms"]));
  const relations = (topology?.edges || []).filter((edge) => edge.source === entity || edge.target === entity).map((edge) => {
    const other = edge.source === entity ? edge.target : edge.source;
    const node = nodes.get(other);
    return { relation: `${word(edge.edge_type)} ${edge.source === entity ? "→" : "←"}`, entity_id: other, label: node?.label, health: node && healthNow(node), provenance: edge.provenance };
  });
  table($("detail-relations"), topology && relations);
  table($("detail-properties"), topology && Object.entries(node?.properties || {}).map(([property, value]) => ({ property, value })));
  table($("detail-timeline"), timeline?.items, ["timestamp", "kind", "entity_id", "summary"]);
  table($("detail-incidents"), incidents?.items, ["title", "severity", "state", "created_at", "resolved_at"], INCIDENT_ROWS);
  table($("detail-anomalies"), anomalies?.items, ["severity", "kind", "protocol", "description", "started_at", "ended_at", "false_positive"], { actions: anomalyButtons });
  table($("detail-silences"), silences?.items.filter((silence) => silence.entity_id === entity), ["reason", "starts_at", "expires_at", "recurrence", "created_by"], {
    actions: silenceButtons,
    empty: itself?.silenced ? "Lo silencia otro más amplio, por etiqueta, tipo o subred: está en Incidentes, Silencios."
      : itself ? "No está silenciado." : "No tiene un silencio propio. No se sabe si lo cubre otro más amplio, por etiqueta, tipo o subred."
  });
  table($("detail-checks"), checks?.items, ["observed_at", "protocol", "target", "success", "latency_ms", "packet_loss_pct", "jitter_ms", "error"]);

  const polled = protocols.has("snmp");
  $("detail-snmp").hidden = !polled;
  if (same) return errors;
  if (polled) {
    const target = `target_id=${encodeURIComponent(entity)}`, history = "/api/v1/snmp/devices/history";
    const snmp = await requestAll([`${history}?${target}`, `/api/v1/snmp/interfaces?${target}`]);
    if (version !== generation) return [];
    const [past, ports] = snmp.answers.map((answer) => answer && rowsOf(answer));
    drawCharts($("detail-resources"), past && historyCharts(history, past));
    table($("detail-interfaces"), ports, PORT_COLUMNS);
    errors.push(...snmp.errors);
  }
  lately = errors.length ? null : { ...rest, state, at: Date.now() };
  return errors;
}

// What the checks that somebody has asked for have found. It stays there, so it says of when it is
function foundText({ entity_id: id, finished, results }) {
  if (!finished) return `«${id}» se está comprobando todavía. Lo que salga estará en sus últimos checks.`;
  if (!results.length) return `No ha salido ningún resultado de «${id}».`;
  const each = results.map(({ protocol, success, latency_ms: latency, error }) => `el check ${protocol} ${success
    ? `va bien${latency === null ? "" : ` (${milliseconds(latency)})`}` : `falla (${error || "no dice por qué"})`}`);
  return `«${id}», a las ${new Date().toLocaleTimeString()}: ${each.join("; ")}.`;
}

// Returns whether there was something to ask for
async function refreshData(version) {
  const [, path, , columns, toRows] = current.resources[Number($("resource").value)];
  const missing = [...new URLSearchParams(applied)].filter(([, value]) => !value).map(([name]) => `${name}=`);
  if (missing.length) {
    clearData();
    table($("data-result"), [], null, { empty: `Escribe arriba, en los parámetros, el valor de ${missing.join(" y de ")}` });
    return false;
  }
  const data = await read(path + (applied ? `?${applied}` : ""));
  if (version !== generation) return true;
  const rows = toRows ? rowsOf(data).flatMap(toRows) : rowsOf(data);
  table($("data-result"), rows, columns, ROWS[path]);
  compareSites($("compare-chart"), path === "/api/v1/sites/compare" ? rows : []);
  applyFilter();
  updatePager(data);
  const paged = Number.isFinite(data.total) && Number.isFinite(data.limit);
  $("data-meta").textContent = (paged ? `${data.total} en total · mostrando ${rows.length} desde ${data.offset ?? 0} (límite ${data.limit})` : rows.length === 1 ? "1 fila." : `${rows.length} filas.`)
    + (data.enabled === false ? " Desactivado en la configuración." : "")
    + (data.truncated ? " Hay más, que no caben aquí." : "");
  drawCharts($("history-chart"), historyCharts(path, rows));
  return true;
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

let latest = null; // the last query of what is seen

function refresh(automatic = false) {
  latest = readAll(automatic);
}

// For whoever has to wait until it has been read: another query may take the place of this one. Says
// whether something, of the page or of the window that covers it, could not be read
async function reread() {
  let asked, old;
  refresh();
  do old = await (asked = latest); while (asked !== latest);
  return old;
}

async function readAll(automatic) {
  if (current.id === "actions") return false;
  if (current.id === "grafana" || current.id === "prometheus") { checkExternal(false); return false; }
  const version = supersede();
  let asked = true, old = false;
  refreshing++;
  showConnection("Consultando…");
  const incident = refreshIncident(version, automatic);
  try {
    if (current.id === "overview" || current.id === "detail") {
      const errors = await (current.id === "detail" ? refreshDetail : refreshOverview)(version, automatic);
      if (errors.length) throw Object.assign(new Error([...new Set(errors.map(({ message }) => message))].join("\n")), { status: errors[0].status });
    } else if (current.id === "topology") {
      await refreshTopology(version);
    } else if (current.id === "telegram") {
      await refreshTelegram(version);
    } else if (current.id === "captures") {
      await refreshCaptures(version);
    } else {
      asked = await refreshData(version);
    }
    if (version !== generation) return false;
    say("stale", "");
    if (!asked) { showConnection("Sin consultar"); return false; }
    showConnection("Conectado", "ok");
    readAt = new Date().toLocaleTimeString();
    $("updated").textContent = `Última consulta: ${readAt}`;
    if (folds && token && matchMedia("(max-width: 650px)").matches) $("access").open = false;
    folds = false;
  } catch (error) {
    if (version !== generation) return false;
    old = true;
    showConnection("Error de consulta", "bad");
    if (error.status === 401) $("access").open = true;
    sayStale("stale", error, automatic);
  } finally {
    old = await incident || old;
    refreshing--;
  }
  return old;
}

function showConnection(text, tone = "") {
  $("connection").textContent = text;
  $("connection").className = `status ${tone}`.trim();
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

const SENT = { ok: "enviado", bad: "error", warn: "sin respuesta" };

function addHistory(kind, summary, tone, detail) {
  const list = $("tg-history");
  list.querySelector(".hint")?.remove();
  const item = element("li", tone);
  item.append(element("span", `badge ${tone}`, SENT[tone]), element("strong", "", kind), element("span", "", summary));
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
    addHistory(kind, summary, "ok");
    done(result);
  }, (error, name) => {
    addHistory(kind, summary, error.unsure ? "warn" : "bad", error.message);
    showNotice(`${error.unsure ? "No se sabe si se ha enviado" : "No se ha podido enviar"}: ${error.message}`, name);
  });
  allowSending();
}

function allowSending() {
  ["tg-send", "tg-alert-send"].forEach((id) => { $(id).disabled = !telegramConfigured || working.has(keyOf($(id))); });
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
    row.dataset.id = item.received_at;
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
let captureTimer;

function captureButtons(capture) {
  const path = `/api/v1/captures/${encodeURIComponent(capture.id)}`;
  const actions = {
    running: [["Parar", () => request(`${path}/stop`, "POST")]],
    completed: [
      ["Descargar", () => download(`${path}/pcap`, `netwatch-${capture.interface}-${capture.id}.pcap`)],
      ["Borrar", () => request(path, "DELETE"), `¿Borrar los paquetes de la captura «${capture.reason}» (${capture.interface}, ${formatDate(capture.started_at)})? No se pueden recuperar.`]
    ]
  }[capture.state] || [];
  return actions.map(([label, action, question]) => actionButton(label, `${label} la captura «${capture.reason}»`, (button) => {
    if (!question || confirm(question)) change(button, action);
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
    row.dataset.id = capture.id;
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
    captureTimer = setTimeout(() => { if (current.id === "captures" && $("auto-refresh").checked) refresh(true); }, Math.max(left, 0) + 1500);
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
  change($("cap-start"), () => request("/api/v1/captures", "POST", body));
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
  }, (error, name) => {
    const why = `${error.unsure ? "No se sabe si se ha hecho" : "Error"}: ${error.message}`;
    $("action-result").textContent = why;
    showNotice(why, name);
  });
});
$("connect").addEventListener("click", () => {
  const header = $("token-header").value.trim();
  if (!header) { showNotice("Introduce el nombre de la cabecera de autenticación."); return; }
  try { new Headers({ [header]: $("token").value }); } catch { showNotice("La cabecera o el token tienen caracteres que no se pueden enviar."); return; }
  if (token !== $("token").value || tokenHeader !== header) forgetSession();
  token = $("token").value;
  tokenHeader = header;
  folds = true;
  saveSession();
  showNotice("");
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
  forgetTime();
  refresh();
});
$("detail-window").addEventListener("change", () => refresh());
$("detail-form").addEventListener("submit", (event) => {
  event.preventDefault();
  const address = detailAddress($("detail-entity").value.trim());
  if (location.hash === address) refresh(); else location.hash = address;
});
$("silence-form").addEventListener("submit", (event) => {
  event.preventDefault();
  const silence = { entity_id: entity, reason: $("silence-reason").value.trim(), duration_minutes: Number($("silence-minutes").value) };
  const until = new Date(Date.now() + silence.duration_minutes * 60000).toLocaleString();
  if (!confirm(`¿Silenciar los avisos de «${entity}» hasta ${until}?`)) return;
  change(event.submitter, () => request("/api/v1/silences", "POST", silence), () => {
    if (entity === silence.entity_id) $("silence-reason").value = "";
  });
});
// For whoever has just repaired it, and does not want to wait for its turn
$("detail-check").addEventListener("click", () => {
  const button = $("detail-check"), name = nameOf(button);
  change(button, () => {
    showNotice(`Comprobando «${entity}»…`, name); // it can take some seconds
    return request("/api/v1/checks/run", "POST", { entity_id: entity });
  }, (result) => { showNotice(foundText(result), name); return true; });
});
$("incident-leave").addEventListener("click", () => $("incident").close());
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
  if (selecting()) {
    if (["actions", "grafana", "prometheus"].includes(current.id)) return; // nothing there gets old
    showConnection(readAt ? `En pausa desde ${readAt}` : "En pausa");
    $("updated").textContent = `Última consulta: ${readAt || "ninguna"}. En pausa mientras haya texto seleccionado.`;
    return;
  }
  refresh(true);
}, 15000);
restoreSession();
actionChanged();
openAddress();
