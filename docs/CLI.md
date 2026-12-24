# CLI Reference — All Available Commands

> **Estado** (2026-12-18): sintaxis y `--help` verificados contra el binario release; los ejemplos de salida provienen del código y **no se han re-ejecutado** en esta revisión. Resumen rápido de comandos: [COMMANDS.md](COMMANDS.md).

---

## Estructura general

```bash
netwatch [OPCIONES] [SUBCOMANDO]
```

### Opciones globales

| Flag | Descripción |
|------|-------------|
| `--config <PATH>` | Ruta a archivo de configuración YAML (default: `$XDG_CONFIG_HOME/netwatch/netwatch.yaml` o `config.yaml` en cwd) |
| `--help` | Ayuda general |
| `--version` | Versión del binario |

---

## Subcomandos

### `netwatch discover`

Descubrimiento pasivo de red local.

#### `netwatch discover local`

Lista las interfaces, las rutas IPv4 e IPv6 y los vecinos (ARP y NDP) del host local. Los lee del kernel (`/sys/class/net`, `/proc/net/route`, `/proc/net/ipv6_route` y netlink); no envía nada a la red.

```bash
netwatch discover local
```

**Argumentos**: Ninguno.

**Salida esperada (stdout)**:
```
Discovered N interfaces:
  - name: eth0, state: up, ip4: 192.168.1.10, ip6: fe80::..., mac: aa:bb:cc:dd:ee:ff, mtu: 1500
  ...
Discovered M routes:
  - dest: 0.0.0.0/0, via: 192.168.1.1, dev: eth0, metric: 100, mask: 0.0.0.0
  ...
Discovered K neighbors:
  - address: 192.168.1.1, mac: 02:00:5e:00:53:01, dev: eth0, seen: 4 s ago
  ...
```

**Estado**: ✅ Implementado (`main.rs:288-316`), ✅ `--help` verificado.

**Código**: `discovery::interfaces::discover_interfaces()`, `discovery::routing::discover_routes()`, `discovery::neighbors::discover_neighbors()`.

---

### `netwatch monitor`

Checks ad-hoc de conectividad.

#### `netwatch monitor ping <TARGET>`

ICMP echo request (requiere binario `ping` en PATH).

```bash
netwatch monitor ping 1.2.3.4
netwatch monitor ping 1.2.3.4 --count 10   # adds "quality": packet loss and jitter (verified on loopback)
```

`--count` (2-20) envía una ráfaga y añade `quality` con `packet_loss_percent`, `rtt_*_ms` y `jitter_ms` (desviación típica del RTT). El comando no guarda nada; para tener el histórico, usa un check `icmp` en `synthetic_checks`.

**Argumentos**:
- `TARGET` (string, requerido): IP o hostname destino.

**Salida esperada (JSON, stdout)**:
```json
{
  "target": "1.2.3.4",
  "protocol": "icmp",
  "timestamp": "2026-12-01T12:00:00Z",
  "success": true,
  "latency_ms": 1.23,
  "error": null,
  "observed_at": "2026-12-01T12:00:00Z",
  "timeout_ms": 2000,
  "evidence": "icmp"
}
```

**Timeout**: 2000 ms, fijo en la CLI. La política SSRF no se aplica: el destino lo escribe el operador.

**Estado**: ✅ Implementado, ✅ `--help` verificado.

---

#### `netwatch monitor tcp <HOST> <PORT>`

TCP connection check.

```bash
netwatch monitor tcp example.com 443
```

**Argumentos**:
- `HOST` (string, requerido): Hostname o IP.
- `PORT` (u16, requerido): Puerto TCP.

**Salida esperada (JSON)**:
```json
{
  "target": "example.com:443",
  "protocol": "tcp",
  "timestamp": "2026-12-01T12:00:00Z",
  "success": true,
  "latency_ms": 12.5,
  "error": null,
  "observed_at": "2026-12-01T12:00:00Z",
  "timeout_ms": 2000,
  "evidence": "tcp_probe"
}
```

**Timeout**: 2000 ms, fijo en la CLI. Hasta el 2026-12-23 `HOST` solo podía ser una IP.

**Estado**: ✅ Implementado, ✅ `--help` verificado.

---

### `netwatch capacity`

Reportes de planificación de capacidad.

#### `netwatch capacity report [--format <FORMAT>]`

Genera reporte de capacity planning (regresión lineal, time-to-saturation).

```bash
netwatch capacity report                    # markdown (default)
netwatch capacity report --format markdown  # explícito
netwatch capacity report --format json      # JSON
```

**Opciones**:
- `--format <FORMAT>`: `markdown` (default) o `json`.

**Salida esperada (markdown)**:
```markdown
# Capacity Planning Report
Generated: 2026-12-01T12:00:00Z

## Series Analyzed
- metric: cpu_usage, entity: server-1, points: 168
  - Slope: 0.05%/hour
  - R²: 0.72
  - Time to saturation (90%): 45 days
  ...
```

**Salida esperada (json)**:
```json
{
  "series": [...],
  "projections": {
    "cpu_usage": { "time_to_saturation_days": 45, "slope": 0.05, "r2": 0.72 }
  }
}
```

**Estado**: ✅ Implementado (`main.rs:80-86, 320-332`), ✅ `--help` verificado.

**Código**: `capacity_planning::CapacityPlanner::analyze_capacity()`.

---

### `netwatch incident`

#### `netwatch incident report <ID> [--format markdown|json] [--before-minutes N] [--after-minutes N]`

Informe reproducible de un incidente, construido solo con datos persistidos (incidente, eventos, checks, silencios, topología de aquel momento). Lee la base de `storage.path` del `--config` (o `NETWATCH_STORAGE_PATH`); si el fichero no existe falla sin crearlo.

```bash
netwatch --config config.yaml incident report <INCIDENT_ID>                  # markdown
netwatch --config config.yaml incident report <INCIDENT_ID> --format json    # JSON (schema_version 1)
```

El `<ID>` sale de `GET /api/v1/incidents`. Contenido: cabecera, **timeline** (transiciones con actor, cambios de estado de los checks, anomalías, alertas, otros incidentes y silencios de la entidad y de aquello de lo que depende, y los cambios de la red), **mediciones** antes/durante/después (checks, fallos, disponibilidad, p50/p95 de latencia), entidades afectadas (la principal y vecinas en la topología), silencios de mantenimiento, **causas probables** (con su confianza, sus evidencias, el camino de dependencias y lo que decidió un operador; ver [API.md](API.md#root-cause-analysis)) y **comandos de diagnóstico** copiables (`ping`, `traceroute`, `dig`, `curl`, `netwatch monitor tcp`) derivados de los targets observados; los targets con caracteres no válidos para un host se descartan.

- Ventanas: `--before-minutes` (30 por defecto) y `--after-minutes` (15), de 0 a 1440.
- Redacción: valores de claves tipo token/password/secret/authorization/api_key/cookie/community y cadenas con aspecto de token de Telegram o `Bearer ...` salen como `[REDACTED]`.
- Límite de 5000 filas por sección; si se alcanza, el informe lo indica en `truncated`.
- No incluye comandos `snmpwalk`.
- La API da el mismo informe en `GET /api/v1/incidents/<ID>/report?format=json|markdown`.

---

### `netwatch topology`

#### `netwatch topology export [--format mermaid|dot|json]`

Imprime el grafo que ha descubierto el servidor, leído de la base de `storage.path` del `--config` (o `NETWATCH_STORAGE_PATH`); si el fichero no existe falla sin crearlo.

```bash
netwatch --config config.yaml topology export                                  # Mermaid, para un README o GitHub
netwatch --config config.yaml topology export --format dot | dot -Tsvg > red.svg   # con Graphviz
netwatch --config config.yaml topology export --format json > red.json
```

Mermaid y DOT llevan los nombres y los estados. El JSON lleva también las propiedades, con las direcciones MAC. La API da lo mismo en `GET /api/v1/topology?format=` ([API.md](API.md#topology)).

---

### `netwatch inventory`

#### `netwatch inventory drift [--format markdown|json] [--exit-code]`

Compara la sección `inventory` de la configuración con lo que hay ahora: las interfaces y rutas del
host, y lo que el servidor guardó de los equipos SNMP, los vecinos y los checks. Con `--exit-code`
termina con 1 si algo difiere (lo que no se puede comprobar no cuenta). Muestra las MAC.

#### `netwatch inventory export`

Imprime lo que hay ahora como sección `inventory`, para revisarla y pegarla en la configuración. No
incluye los puertos de los equipos SNMP: los que interese vigilar se añaden a mano.

```bash
netwatch --config config.yaml inventory export > inventario.yaml
netwatch --config config.yaml inventory drift --exit-code
```

### `netwatch capture`

Captura paquetes en un fichero con `tcpdump`, solo las cabeceras salvo que se pida el contenido. No necesita el servidor ni `capture.enabled`, pero sí los privilegios de `tcpdump`: root o `CAP_NET_RAW` ([OPERATIONS.md](OPERATIONS.md#packet-captures)). Con `--config` se usa su `capture.tcpdump_path`.

```bash
sudo netwatch capture --interface eth0 --seconds 30 --output web.pcap --host 192.0.2.10 --port 443
```

| Opción | Descripción |
|--------|-------------|
| `--interface <IF>` | Interfaz (requerida); `any` son todas |
| `--seconds <N>` | Duración, de 1 a 600 (requerida). Con Ctrl+C termina antes y conserva lo capturado |
| `--output <FICHERO>` | Fichero pcap que se crea, legible solo por su dueño (requerida). Si ya existe, no se sobrescribe |
| `--max-bytes <N>` | Termina al llegar a este tamaño: de 1024 a 1073741824 (por defecto, 10485760) |
| `--host <IP>`, `--port <N>`, `--protocol <P>` | Solo los paquetes de o hacia esa dirección, ese puerto o ese protocolo (`tcp`, `udp`, `icmp`, `icmp6`, `arp`) |
| `--payload` | Guarda también el contenido de los paquetes |

**Salida (JSON, stdout)**: `stopped_by` es `duration`, `size` o `request` (Ctrl+C).

```json
{"bytes":2264,"output":"web.pcap","packets":24,"payload":false,"stopped_by":"duration"}
```

Si falla, sale con código distinto de 0, explica el motivo en stderr y no deja el fichero.

---

## Modo Servidor (sin subcomando)

```bash
netwatch [--config <PATH>]
```

Inicia el servidor HTTP API + scheduler + background jobs.

- Lee config de `--config` o default.
- Migraciones SQL embebidas en el binario en compilación (`storage::MIGRATOR`, `sqlx::migrate!`); no dependen del directorio actual.
- Carga `.env` al inicio (`config::load_env_file()`).
- Bind por defecto: `127.0.0.1:8080` (config `agent.listen`).
- Logs via `tracing` (nivel en `logging.level` o `NETWATCH_LOG_LEVEL`).
- Graceful shutdown en SIGINT/SIGTERM (drena writer actor, cierra pool SQLite, aborta scheduler).

**Estado**: ✅ Implementado (`main.rs:206-693`), ✅ `--help` verificado.

---

## Variables de entorno que afectan al CLI

| Variable | Efecto |
|----------|--------|
| `NETWATCH_STORAGE_PATH` | Sobrescribe `storage.path` |
| `NETWATCH_LOG_LEVEL` | Sobrescribe `logging.level` |
| `NETWATCH_LISTEN` | Sobrescribe `agent.listen` |
| `TELEGRAM_BOT_TOKEN` | Usado si `telegram.enabled: true` |
| `TELEGRAM_CHAT_ID` | Usado si `telegram.enabled: true` |

---

## Códigos de salida

| Código | Significado |
|--------|-------------|
| 0 | Éxito |
| 1 | Error genérico (config, BD, red, etc.) |
| 130 | SIGINT (Ctrl+C) |
| 143 | SIGTERM |

---

## Verificaciones

| Test | Estado |
|------|--------|
| `cargo test` (incluye `cli_tests.rs`) | ✅ 228 passed, 0 failed (2026-12-18) |
| `./scripts/e2e_smoke.sh` (5 CLI tests: version, help, monitor ping, monitor tcp, discover local) | ❌ no verificado (requiere binario release) |
| Ejecución manual de cada subcomando | ❌ no verificado |

---

## Notas y limitaciones conocidas

1. **No hay subcomando `netwatch config validate`** — validación solo al cargar.
2. **No hay subcomando para gestionar tokens de auth** — se hace con `scripts/api_token.py` y `SIGHUP` (ver [AUTH.md](AUTH.md)).
3. **Timeouts hardcoded en CLI** (2000ms) — no configurables via flag.
4. **No hay output format flag** (JSON only) — salvo `capacity report --format`.
5. **ICMP requiere binario `ping`** — en contenedor: `iputils-ping` (Dockerfile lo instala).
6. **Discovery solo Linux** — `/sys/class/net`, `/proc/net/route`; no funciona en macOS/Windows nativo.