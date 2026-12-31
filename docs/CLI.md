# CLI Reference — All Available Commands

> `tests/cli_tests.rs` y `./scripts/e2e_smoke.sh` ejecutan los subcomandos con el binario. Resumen rápido: [COMMANDS.md](COMMANDS.md).

---

## Estructura general

```bash
netwatch [OPCIONES] [SUBCOMANDO]
```

### Opciones globales

| Flag | Descripción |
|------|-------------|
| `--config <PATH>` | Ruta a archivo de configuración YAML. Sin ella no se lee ninguno: se usan los valores por defecto y las variables de entorno |
| `--help` | Ayuda general |
| `--version` | Versión del binario |

---

## Subcomandos

### `netwatch config`

#### `netwatch config validate --config <PATH>`

Dice si el servidor arrancaría con ese archivo, sin arrancarlo. Lo lee igual que él, con el `.env` y las
variables de entorno, y carga también los certificados de `tls` y `upstream`.

```bash
netwatch config validate --config config.yaml
```

- **stdout**: `config.yaml: valid`.
- **stderr**: una línea `warning: …` por cada cosa que vale pero seguramente no es lo que se quería, como una
  opción mal escrita, que se ignora; o el motivo por el que no arrancaría, y sale con 1.

Ejecútalo en el directorio en el que arranca el servidor: el `.env` y las rutas relativas se buscan desde ahí.
No mira lo que depende del momento: si el puerto está libre, si se puede escribir en la base de datos, si está
`tcpdump` o si un destino contesta ([CONFIGURATION.md](CONFIGURATION.md#validation)).

---

### `netwatch discover`

Descubrimiento pasivo de red local.

#### `netwatch discover local`

Lista las interfaces, las rutas IPv4 e IPv6 y los vecinos (ARP y NDP) del host local. No envía nada a la red: pregunta al sistema. En Linux, al kernel (`/sys/class/net`, `/proc/net/route`, `/proc/net/ipv6_route` y netlink); en macOS y Windows, a los comandos que ya traen ([SETUP.md](SETUP.md#windows-y-macos)).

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
  - dest: 0.0.0.0, via: 192.168.1.1, dev: eth0, metric: 100, mask: none
  ...
Discovered K neighbors:
  - address: 192.168.1.1, mac: 02:00:5e:00:53:01, dev: eth0, seen: 4 s ago
  ...
```

Un dato que el sistema no da sale como `none`, o `seen: unknown` en un vecino: Windows, por ejemplo, solo dice cuándo lo vio si es ahora mismo.

**Código**: `discovery::interfaces::discover_interfaces()`, `discovery::routing::discover_routes()`, `discovery::neighbors::discover_neighbors()`.

---

### `netwatch monitor`

Checks ad-hoc de conectividad.

#### `netwatch monitor ping <TARGET>`

ICMP echo request (requiere binario `ping` en PATH).

```bash
netwatch monitor ping 1.2.3.4
netwatch monitor ping 1.2.3.4 --count 10   # adds "quality": packet loss and jitter (verified on loopback)
netwatch monitor ping 1.2.3.4 --timeout-ms 5000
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

**Timeout**: `--timeout-ms`, de 1 a 60000 (por defecto, 2000). La política SSRF no se aplica: el destino lo escribe el operador.

**Estado**: ✅ Implementado, ✅ `--help` verificado.

---

#### `netwatch monitor tcp <HOST> <PORT>`

TCP connection check.

```bash
netwatch monitor tcp example.com 443
netwatch monitor tcp example.com 443 --timeout-ms 5000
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

**Timeout**: `--timeout-ms`, de 1 a 60000 (por defecto, 2000). Un puerto cerrado de Windows tarda unos dos segundos en decirlo: con más tiempo, el error es «refused» y no «timeout». Hasta el 2026-12-23 `HOST` solo podía ser una IP.

**Estado**: ✅ Implementado, ✅ `--help` verificado.

---

### `netwatch capacity`

Reportes de planificación de capacidad.

#### `netwatch capacity report [--format <FORMAT>]`

Tendencia de las latencias guardadas, por medias horarias: recta o exponencial, la fecha en que cada una
llega al umbral con su intervalo de confianza y, si el nivel dio un salto, solo lo posterior a él. Usa la
sección `capacity` de `--config`, aunque tenga `enabled: false`.

```bash
netwatch --config config.yaml capacity report                # markdown (por defecto)
netwatch --config config.yaml capacity report --format json  # JSON
```

**Opciones**:
- `--format <FORMAT>`: `markdown` (por defecto) o `json`.

Los campos del JSON están en [API.md](API.md#capacity-planning). La capacidad de las interfaces y de la CPU
y la memoria de los equipos SNMP está en `GET /api/v1/capacity/interfaces` y `/devices`, y el job
`capacity_planning` avisa antes de que se agoten.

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

Captura paquetes en un fichero con `tcpdump`, solo las cabeceras salvo que se pida el contenido. No existe en Windows. No necesita el servidor ni `capture.enabled`, pero sí los privilegios de `tcpdump`: root (el único que puede en macOS) o `CAP_NET_RAW` ([OPERATIONS.md](OPERATIONS.md#packet-captures)). Con `--config` se usa su `capture.tcpdump_path`.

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

### `netwatch licenses`

Enseña la licencia de Netwatch y las del código que el programa lleva dentro: la lista de los crates, con la
licencia de cada uno, y después los textos y los avisos que traen. Es el fichero
[THIRD-PARTY-NOTICES.txt](../THIRD-PARTY-NOTICES.txt), que va dentro del binario. No lee la configuración.

```bash
netwatch licenses | less
```

---

## Modo Servidor (sin subcomando)

```bash
netwatch [--config <PATH>]
```

Inicia el servidor HTTP API + scheduler + background jobs.

- Lee la configuración de `--config`; sin ella, usa los valores por defecto.
- Migraciones SQL embebidas en el binario en compilación (`storage::MIGRATOR`, `sqlx::migrate!`); no dependen del directorio actual.
- Carga `.env` al inicio (`config::load_env_file()`).
- Bind por defecto: `127.0.0.1:8080` (config `agent.listen`).
- Logs via `tracing` (nivel en `logging.level` o `NETWATCH_LOG_LEVEL`).
- Graceful shutdown en SIGINT/SIGTERM (drena writer actor, cierra pool SQLite, aborta scheduler). En Windows, con Ctrl+C o Ctrl+Inter, al cerrar la ventana y al apagar el equipo.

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
| 0 | Éxito. También, la parada ordenada del servidor con SIGINT (Ctrl+C) o SIGTERM |
| 1 | Error (configuración, base de datos, red…), o diferencias con `inventory drift --exit-code` |
| 2 | Argumentos no válidos |

---

## Notas y limitaciones conocidas

1. **Los informes y las exportaciones no cambian nada en la base de datos** (`capacity report`, `incident report`, `topology export`, `inventory drift` e `inventory export`), así que se pueden pedir con el servidor en marcha. Si la base es de una versión anterior a la del comando, lo dicen y terminan con 1: la pone al día el servidor al arrancar.
2. **No hay subcomando para gestionar tokens de auth** — se hace con `scripts/api_token.py` y `SIGHUP` (ver [AUTH.md](AUTH.md)).
3. **`--format` solo existe en los informes y exportaciones** (`capacity report`, `incident report`, `topology export`, `inventory drift`); los demás subcomandos tienen una única salida.
4. **ICMP requiere binario `ping`** — en contenedor: `iputils-ping` (Dockerfile lo instala).
5. **Lo que cambia en Windows y macOS** — en Windows no hay `netwatch capture`, VLAN del equipo ni `SIGHUP` ([SETUP.md](SETUP.md#windows-y-macos)).