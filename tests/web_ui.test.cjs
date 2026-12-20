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
    if (url.pathname === "/service") {
      res.writeHead(200, { "content-type": "text/html" });
      res.end("<!doctype html><title>Servicio de prueba</title><p>Servicio de prueba</p>");
      return;
    }
    if (url.pathname === "/health") return reply(res, 200, { status: "ok" });
    if (req.headers.authorization !== `Bearer ${token}`) return reply(res, 401, { error: "Unauthorized" });
    if (url.pathname === "/api/v1/topology") return reply(res, 200, fixture);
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
  assert.equal(await page.locator("#summary .metric").count(), 4);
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

test("external frames reject unsafe URLs and load a separate origin", async (t) => {
  const page = await openPage(t);
  await page.getByRole("button", { name: "Grafana" }).click();
  await page.locator("#external-url").fill(`${base}/service`);
  await page.getByRole("button", { name: "Mostrar" }).click();
  await page.getByText(/otro origen, sin credenciales/).waitFor();
  await page.locator("#external-url").fill(`http://user:pass@localhost:${server.address().port}/service`);
  await page.getByRole("button", { name: "Mostrar" }).click();
  await page.getByText(/otro origen, sin credenciales/).waitFor();
  await page.locator("#external-url").fill(`http://localhost:${server.address().port}/service`);
  await page.getByRole("button", { name: "Mostrar" }).click();
  await page.frameLocator("#external-frame").getByText("Servicio de prueba").waitFor();
  assert.equal(await page.getByRole("link", { name: "Abrir en otra pestaña" }).isVisible(), true);
  await page.getByRole("button", { name: "Prometheus", exact: true }).click();
  assert.equal(await page.locator("#external-url").inputValue(), "");
});
