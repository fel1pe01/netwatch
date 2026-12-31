# Comandos de Netwatch — guía rápida

Todo lo que necesitas copiar y pegar. Los comandos de la sección CLI/API se comprueban contra el binario release con `./scripts/e2e_smoke.sh`; el stack de Docker, con `./scripts/compose_smoke.sh`.

> Las migraciones van embebidas en el binario, así que `netwatch` arranca desde cualquier directorio. Ejecútalo desde la raíz del repo si quieres que cargue su `.env`.

## 1. Primer arranque (5 pasos)

```bash
cargo build --locked --release                 # 1. compilar → target/release/netwatch
cp .env.example .env                           # 2. variables (opcional con config.example.yaml: ya no exige ninguna)
cp config.example.yaml config.yaml             # 3. configuración
python3 -c "import secrets; print(secrets.token_urlsafe(32))"   # 4. genera un token
# 5. pega el token en config.yaml → auth.tokens (ver sección 4) y arranca:
./target/release/netwatch --config config.yaml
```

Comprobar que responde:

```bash
curl http://127.0.0.1:8080/health              # {"status":"ok"}
```

## 2. CLI

| Comando | Qué hace |
|---------|----------|
| `netwatch` | Arranca servidor HTTP + scheduler |
| `netwatch --config <PATH>` | Igual, con fichero de configuración |
| `netwatch --version` / `--help` | Versión / ayuda |
| `netwatch config validate --config <PATH>` | Dice si arrancaría con ese fichero y qué opciones no existen |
| `netwatch monitor ping <TARGET>` | ICMP (necesita `ping` instalado); salida JSON. Espera 2 s, o `--timeout-ms` |
| `netwatch monitor tcp <HOST> <PORT>` | Conexión TCP; salida JSON. Espera 2 s, o `--timeout-ms` |
| `netwatch discover local` | Interfaces, rutas y vecinos del host |
| `netwatch inventory drift [--format markdown\|json] [--exit-code]` | Lo que no es como dice la sección `inventory` |
| `netwatch inventory export` | Lo que hay ahora, como sección `inventory` |
| `netwatch topology export [--format mermaid\|dot\|json]` | El grafo descubierto por el servidor, para dibujarlo o guardarlo |
| `netwatch capacity report [--format markdown\|json]` | Informe de planificación de capacidad |
| `netwatch incident report <ID> [--format markdown\|json]` | Informe reproducible de un incidente (ver [CLI.md](CLI.md)) |
| `netwatch capture --interface <IF> --seconds <N> --output <FICHERO>` | Captura paquetes con `tcpdump`, solo las cabeceras (necesita root o `CAP_NET_RAW`; no en Windows; ver [CLI.md](CLI.md)) |
| `netwatch licenses` | Las licencias de Netwatch y del código que lleva dentro |

Ejemplos:

```bash
./target/release/netwatch config validate --config config.yaml
./target/release/netwatch monitor ping 1.1.1.1
./target/release/netwatch monitor tcp example.com 443
./target/release/netwatch discover local
./target/release/netwatch capacity report --format json
./target/release/netwatch --config config.yaml incident report <ID_INCIDENTE>
./target/release/netwatch --config config.yaml topology export --format dot | dot -Tsvg > red.svg   # necesita Graphviz
sudo ./target/release/netwatch capture --interface eth0 --seconds 30 --port 53 --output dns.pcap
```

Detalle: [CLI.md](CLI.md).

## 3. Variables de entorno

| Variable | Efecto |
|----------|--------|
| `NETWATCH_LISTEN` | Sobrescribe `agent.listen` (por defecto `127.0.0.1:8080`) |
| `NETWATCH_STORAGE_PATH` | Sobrescribe `storage.path` (fichero SQLite) |
| `NETWATCH_LOG_LEVEL` | `trace` · `debug` · `info` · `warn` · `error` |
| `TELEGRAM_BOT_TOKEN`, `TELEGRAM_CHAT_ID`, `TELEGRAM_ALLOWED_USER_IDS` | Telegram ([TELEGRAM.md](TELEGRAM.md)) |
| `ANTHROPIC_API_KEY` | El modelo que contesta en el bot, con `assistant.enabled` |
| `NETWATCH_UPSTREAM_TOKEN` | Token de este agente en el Netwatch central (multi-sitio, `upstream.enabled`) |
| `SNMP_COMMUNITY`, `SNMP_AUTH_PASSWORD`, `SNMP_PRIV_PASSWORD`, `API_TOKEN` | Se referencian como `${VAR:-}` en el ejemplo (opcionales). Con `${VAR}` sin valor por defecto la variable es obligatoria |

Se cargan desde `.env` en el directorio actual (está en `.gitignore`).

## 4. API REST con `curl`

La autenticación está **activada por defecto**. Con `tokens: {}` todo `/api/v1/*` devuelve `401`. Añade un token en `config.yaml` (`role` en minúsculas y `permissions` obligatorio):

```yaml
auth:
  enabled: true
  tokens:
    "TU_TOKEN":
      username: "admin"
      role: "administrator"            # administrator | operator | viewer | agent
      permissions: ["Read", "Write", "Configure", "Admin"]
```

```bash
export TOKEN="TU_TOKEN"
H="Authorization: Bearer $TOKEN"
B=http://127.0.0.1:8080
```

| Acción | Comando |
|--------|---------|
| Salud (público) | `curl $B/health` |
| Métricas Prometheus (público) | `curl $B/metrics` |
| Interfaces | `curl -H "$H" $B/api/v1/interfaces` |
| Rutas | `curl -H "$H" $B/api/v1/routes` |
| Dispositivos / hosts | `curl -H "$H" $B/api/v1/devices` · `curl -H "$H" $B/api/v1/hosts` |
| Resultados de checks | `curl -H "$H" "$B/api/v1/checks?limit=10&protocol=icmp&success=false"` |
| Eventos | `curl -H "$H" "$B/api/v1/events?limit=10&event_type=check_completed"` |
| Topología (nodos y aristas) / dibujada | `curl -H "$H" $B/api/v1/topology` · `curl -H "$H" "$B/api/v1/topology?format=mermaid"` |
| Versiones de la topología / qué ha cambiado desde una | `curl -H "$H" $B/api/v1/topology/snapshots` · `curl -H "$H" "$B/api/v1/topology/diff?from=<ID>"` |
| Latencias anómalas que siguen | `curl -H "$H" "$B/api/v1/anomalies?active=true"` |
| Reglas de alerta y dónde saltan ahora | `curl -H "$H" $B/api/v1/alerts/rules` |
| Diferencias con el inventario esperado | `curl -H "$H" "$B/api/v1/inventory/drift"` |
| Equipos vistos en las redes del host (ARP y NDP) | `curl -H "$H" "$B/api/v1/neighbors?present=true"` |
| Qué hay conectado a cada puerto de los equipos SNMP (LLDP) | `curl -H "$H" "$B/api/v1/snmp/neighbors?target_id=core-sw-1"` |
| Cómo está todo ahora, lo peor primero | `curl -H "$H" $B/api/v1/overview` |
| Incidentes (filtra con `?state=open`) | `curl -H "$H" "$B/api/v1/incidents?state=open"` |
| Reconocer / resolver / cerrar incidente (rol operator) | `curl -X POST -H "$H" -H "Content-Type: application/json" -d '{"reason":"..."}' $B/api/v1/incidents/<ID>/acknowledge` (también `resolve`, `close`) |
| Silenciar una entidad 30 min (rol operator) | `curl -X POST -H "$H" -H "Content-Type: application/json" -d '{"entity_id":"device-1","reason":"mantenimiento","duration_minutes":30}' $B/api/v1/silences` |
| Silencio semanal recurrente (sáb 02:00-05:00 UTC) | `curl -X POST -H "$H" -H "Content-Type: application/json" -d '{"entity_type":"device","reason":"parches","expires_at":"2027-06-01T00:00:00Z","recurrence":{"days":["sat"],"start":"02:00","duration_minutes":180}}' $B/api/v1/silences` |
| Ver silencios activos / cancelar uno | `curl -H "$H" "$B/api/v1/silences?active=true"` · `curl -X DELETE -H "$H" $B/api/v1/silences/<ID>` |
| Dispositivos SNMP / interfaces con tasas | `curl -H "$H" $B/api/v1/snmp/devices` · `curl -H "$H" "$B/api/v1/snmp/interfaces?target_id=core-sw-1"` · historial: `curl -H "$H" "$B/api/v1/snmp/interfaces/history?target_id=core-sw-1&if_index=2&limit=100"` |
| Top interfaces por tráfico (p95, volumen...) | `curl -H "$H" "$B/api/v1/traffic/top?window=24h&by=p95_bps&direction=total&limit=10"` |
| Quién usa la red, por host, conversación o servicio (NetFlow/IPFIX, rol operator) | `curl -H "$H" "$B/api/v1/flows/top?window=1h&group=src"` · `curl -H "$H" "$B/api/v1/flows/top?group=conversation&address=192.0.2.10"` · `curl -H "$H" "$B/api/v1/flows/top?group=service&by=flows"` |
| Escaneos y tráfico inusual detectados / reglas activas (rol operator) | `curl -H "$H" "$B/api/v1/flows/findings?active=true"` · `curl -H "$H" $B/api/v1/flows/rules` |
| Capturar paquetes: 30 s de HTTPS de un host (rol administrator) | `curl -X POST -H "$H" -H "Content-Type: application/json" -d '{"interface":"eth0","duration_seconds":30,"host":"192.0.2.10","port":443,"reason":"web lenta"}' $B/api/v1/captures` |
| Ver las capturas / detener / descargar / borrar (rol administrator) | `curl -H "$H" $B/api/v1/captures` · `curl -X POST -H "$H" $B/api/v1/captures/<ID>/stop` · `curl -H "$H" -o captura.pcap $B/api/v1/captures/<ID>/pcap` · `curl -X DELETE -H "$H" $B/api/v1/captures/<ID>` |
| Tendencia de capacidad por interfaz (días hasta el 80 %, con intervalo) | `curl -H "$H" "$B/api/v1/capacity/interfaces?window=30d&threshold=80"` |
| Tendencia de CPU y memoria por dispositivo SNMP (80 % / 85 %) | `curl -H "$H" "$B/api/v1/capacity/devices?window=30d"` |
| Traps e informs SNMP recibidos | `curl -H "$H" "$B/api/v1/snmp/traps?limit=20"` |
| SLO de una entidad (disponibilidad, presupuesto de error, burn rate) | `curl -H "$H" "$B/api/v1/slo?entity_id=device-1&target=99.9&window=7d"` |
| Agentes multi-sitio y su estado | `curl -H "$H" $B/api/v1/agents` |
| El mismo destino visto desde cada sitio | `curl -H "$H" "$B/api/v1/sites/compare?window=1h&target=192.0.2.10"` |
| Resultados, eventos y topología de un agente | `curl -H "$H" "$B/api/v1/agents/results?agent_id=agent-madrid"` · `curl -H "$H" "$B/api/v1/agents/events?agent_id=agent-madrid"` · `curl -H "$H" "$B/api/v1/agents/topology?agent_id=agent-madrid"` |
| Causas probables de lo que ha fallado (`window=1h` a `30d`) | `curl -H "$H" "$B/api/v1/incidents/hypotheses?window=24h"` |
| Causas probables de un incidente | `curl -H "$H" $B/api/v1/incidents/<ID>/hypotheses` |
| Confirmar (o descartar, con `false`) una causa (rol operator) | `curl -X POST -H "$H" -H "Content-Type: application/json" -d '{"hypothesis_id":"<ID de la causa>","confirmed":true}' $B/api/v1/incidents/<ID>/hypothesis/confirm` |
| Informe de un incidente | `curl -H "$H" "$B/api/v1/incidents/<ID>/report?format=markdown"` |
| Todo lo ocurrido, en orden (de una entidad con `&entity_id=`) | `curl -H "$H" "$B/api/v1/timeline?limit=100"` |
| Ping ad-hoc | `curl -H "$H" -H "Content-Type: application/json" -d '{"target":"1.1.1.1"}' $B/api/v1/monitor/ping` |
| TCP ad-hoc | `curl -H "$H" -H "Content-Type: application/json" -d '{"host":"example.com","port":443}' $B/api/v1/monitor/tcp` |
| Informe de capacidad | `curl -H "$H" -H "Content-Type: application/json" -d '{"format":"markdown"}' $B/api/v1/capacity/report` |

Paginación en `checks`/`events`: `limit` (1–500), `offset`, `since`/`until` (RFC 3339). Referencia completa: [API.md](API.md).

Notas:
- `/api/v1/vlans` (VLAN de los dispositivos SNMP con Q-BRIDGE-MIB y del propio host), `/subnets` y `/gateways` (topología descubierta) devuelven `{ items, total }`.
- Las comprobaciones a `127.0.0.1` o IPs privadas las bloquea SSRF por defecto (`ssrf.allow_loopback` / `allowed_cidrs`).
- Las peticiones `POST` exigen `Content-Type: application/json` (si no, `415`).

## 5. Desarrollo y validación

| Tarea | Comando |
|-------|---------|
| Formato | `cargo fmt --check` |
| Lint estricto | `cargo clippy --all-targets --all-features -- -D warnings` |
| Tests | `cargo test --locked --all-targets --all-features --no-fail-fast` |
| Doc tests | `cargo test --locked --doc --all-features` |
| Build release | `cargo build --locked --release` |
| E2E (necesita binario release y el puerto 8080 libre) | `./scripts/e2e_smoke.sh` |
| **Validación completa antes de push** | `./scripts/check.sh` |
| Iteración rápida | `./scripts/check.sh --quick` |
| Sin Docker / sin audit / sin E2E | `./scripts/check.sh --skip-docker` · `--skip-audit` · `--skip-e2e` |

Un solo test: `cargo test --test http_integration_tests`. Detalle: [TESTING.md](TESTING.md), [DEVELOPMENT.md](DEVELOPMENT.md).

## 6. Docker Compose

```bash
cp .env.example .env
docker compose build netwatch                  # tu copia del código; sin esto, se descarga la última versión
docker compose --profile core up -d            # solo netwatch (puerto 8085 → 8080)
docker compose --profile full up -d            # + prometheus, grafana, alertmanager, kafka
docker compose ps
docker compose logs -f netwatch
docker compose --profile full down             # parar (añade -v para borrar volúmenes)
docker compose config -q                       # validar compose.yaml
```

Perfiles: `core`, `observability`, `messaging`, `full`; sin ninguno, Compose no arranca nada. Compose monta `config.example.yaml` como `/data/netwatch.yaml` con `auth.tokens: {}`: añade un token (edita el fichero) o la API responderá `401`. Detalle: [DOCKER.md](DOCKER.md).

## 7. Operación

| Tarea | Comando |
|-------|---------|
| Backup SQLite (consistente, con manifiesto) | `./scripts/backup.sh --db netwatch.sqlite --out backups --keep 30` |
| Restaurar (con el servidor parado) | `./scripts/restore.sh backups/netwatch-<UTC>.tar.gz --db netwatch.sqlite --force` |
| Lo mismo, cifrado (GnuPG, AES-256; también los del stack) | `./scripts/backup.sh --db netwatch.sqlite --passphrase-file /root/backup.pass` |
| Simulacro automático de backup/restore | `./scripts/backup_restore_drill.sh` |
| Simulacro con el binario (la API sirve lo restaurado; mide el RTO) | `NETWATCH_BIN=target/release/netwatch ./scripts/backup_restore_drill.sh` |
| Backup del stack de Compose (SQLite, snapshot de Prometheus, Grafana, silencios de Alertmanager) | `./scripts/backup_stack.sh --keep 24` |
| Restaurar el stack (tiene que existir: `docker compose --profile full up -d`) | `./scripts/restore_stack.sh backups/stack-<UTC> --force` |
| Simulacro del stack (copia aislada: backup → `down -v` → `up` → restore) | `./scripts/compose_smoke.sh` |
| Prueba de carga (1000 checks + API; p99 < 100 ms, RSS < 500 MB; manual) | `./scripts/load_test.sh` |
| Parar el servidor | `Ctrl+C` (apagado ordenado con SIGINT/SIGTERM) |
| Más logs | `NETWATCH_LOG_LEVEL=debug ./target/release/netwatch --config config.yaml` |
| Aplicar sin reiniciar los tokens, el nivel de log, el límite de peticiones o un certificado renovado | `pkill -HUP -x netwatch` ([detalles](OPERATIONS.md#changing-the-configuration-without-a-restart)) |

Los ficheros `netwatch.sqlite-wal` y `-shm` son normales (modo WAL); no se versionan. Más en [OPERATIONS.md](OPERATIONS.md).

## Problemas frecuentes

| Síntoma | Causa / solución |
|---------|------------------|
| `Required environment variable 'X' not set` | Tu YAML usa `${X}` sin valor por defecto: define `X` en `.env` o usa `${X:-}` |
| `attempt to write a readonly database` al arrancar | `storage.path` apunta a un fichero o carpeta que tu usuario no puede escribir, típicamente `/data/netwatch.sqlite` de root (configs copiadas de `config.example.yaml` antes del 2026-12-22). Usa `path: "netwatch.sqlite"` o `NETWATCH_STORAGE_PATH=./netwatch.sqlite` |
| `missing field …` al cargar YAML | Config antigua: faltan secciones; parte de `config.example.yaml` |
| Contenedor `netwatch` reiniciando con `no such table: check_results` | Imagen anterior a las migraciones embebidas, que leía un `/data/migrations` viejo del volumen. Reconstruye: `docker compose --profile core build netwatch && docker compose --profile core up -d netwatch` (los datos se conservan) |
| ``auth.tokens.…: expected one of `administrator`, …`` / ``missing field `permissions` `` | `role` en minúsculas y añade `permissions`. El token no se escribe: está en la línea que dice |
| `401 Unauthorized` | Sin token en `auth.tokens` o cabecera `Authorization: Bearer …` ausente |
| `SSRF validation failed` | Destino privado/loopback bloqueado; ajusta `ssrf.*` |
| `agent.listen 127.0.0.1:8080: …` al arrancar | Otro programa tiene ese puerto, quizá otro Netwatch. Páralo, o pon uno libre en `agent.listen` o en `NETWATCH_LISTEN` (`127.0.0.1:8090`) |
| Puerto 8080 ocupado (E2E) | Para el otro netwatch |
| El servidor no arranca con `tls.enabled: true` (`Failed to load TLS configuration`) | `cert_file`/`key_file` no se pueden leer, no son PEM válidos o no casan entre sí, falta `ca_file` con `require_client_auth`, o `min_version` no es `1.2`/`1.3`. No hay vuelta a HTTP |
