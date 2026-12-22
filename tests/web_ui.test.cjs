"use strict";

const { test, before, after } = require("node:test");
const assert = require("node:assert/strict");
const { randomBytes } = require("node:crypto");
const { createServer } = require("node:http");
const { readFileSync } = require("node:fs");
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
const mock = { telegramConfigured: true, failSend: false, sent: [], observability: null };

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

function reply(res, status, data) {
  res.writeHead(status, { "content-type": "application/json" });
  res.end(JSON.stringify(data));
}

before(async () => {
  server = createServer((req, res) => {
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
    if (url.pathname === "/api/v1/topology") return reply(res, 200, fixture);
    if (url.pathname === "/api/v1/telegram/status") {
      return reply(res, 200, mock.telegramConfigured
        ? { configured: true, chat: "••••7890", parse_mode: "HTML", forward_alertmanager: false, max_chars: 4096 }
        : { configured: false, forward_alertmanager: false, max_chars: 4096 });
    }
    if (url.pathname === "/api/v1/alerts/received") return reply(res, 200, receivedFixture);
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
    if (url.pathname === "/api/v1/devices" && url.searchParams.get("limit") === "2") {
      const offset = Number(url.searchParams.get("offset") || 0);
      return reply(res, 200, { items: [{ id: `dev-${offset}`, present: true, observed_at: "2026-01-01T00:00:00Z" }, { id: `dev-${offset + 1}`, present: false }], total: 5, limit: 2, offset });
    }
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

test("login rejects a missing token and displays authenticated summary", async (t) => {
  const page = await openPage(t);
  await page.getByText(/HTTP 401/).waitFor();
  await page.locator("#token").fill("invalid");
  await page.locator("#connect").click();
  await page.getByText(/HTTP 401/).waitFor();
  await connect(page);
  assert.equal(await page.locator("#summary .metric").count(), 6);
  assert.equal(await page.locator("#latency-chart svg circle").count(), 1);
  assert.equal(await page.locator("#notice").isHidden(), true);
});

test("topology renders relationships, keyboard selection and untrusted labels safely", async (t) => {
  const page = await openPage(t);
  await connect(page);
  await page.getByRole("button", { name: "Topología", exact: true }).click();
  await page.locator("#topology-graph g.node").first().waitFor();
  assert.equal(await page.locator("#topology-graph g.node").count(), 2);
  assert.equal(await page.locator("#topology-graph line").count(), 1);
  assert.equal(await page.locator("#topology-graph img").count(), 0);
  await page.getByRole("button", { name: "Router (device)" }).focus();
  await page.keyboard.press("Enter");
  assert.match(await page.locator("#topology-detail").textContent(), /"id": "router"/);
});

test("resource queries display rows and SNMP history chart", async (t) => {
  const page = await openPage(t);
  await connect(page);
  await page.getByRole("button", { name: "SNMP y tráfico" }).click();
  await page.locator("#resource").selectOption({ label: "Histórico de interfaz" });
  await page.locator("#query").fill("target_id=router&if_index=2");
  await page.getByRole("button", { name: "Consultar" }).click();
  await page.locator("#history-chart svg").waitFor();
  assert.match(await page.locator("#data-result").textContent(), /42/);
  assert.match(await page.locator("#data-result").textContent(), /24/);
  assert.equal(await page.locator("#history-chart svg circle").count(), 1);
});

test("category navigation presents each available resource and empty results", async (t) => {
  const page = await openPage(t);
  await connect(page);
  for (const [category, resource] of [
    ["Inventario", "Dispositivos"],
    ["Monitorización", "Checks"],
    ["Incidentes", "Incidentes"],
    ["SNMP y tráfico", "Dispositivos SNMP"],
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
  assert.match(await page.locator("#notice").textContent(), /Bad Gateway/);
  assert.equal(mock.sent[0].body.groupLabels.alertname, "NetwatchDown");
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
