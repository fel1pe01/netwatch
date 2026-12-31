# Docker & Docker Compose — Direct Commands

> **Estado**: comprobado con Docker el 2026-12-25 ([resumen](#resumen-de-verificaciones)), con la imagen de amd64 que construye el `Dockerfile`. La primera versión publicada es `ghcr.io/fel1pe01/netwatch:0.1.0`, del 2026-12-27, para amd64 y arm64 ([cómo comprobar su firma](OPERATIONS.md#releases)); la de arm64 no se ha arrancado en un equipo de ese tipo. Si no tienes ninguna imagen, `docker compose up` descarga la de la última versión; para arrancar tu copia del código, `docker compose build netwatch` antes.

---

## Imagen Docker

### Dockerfile (multi-stage)

```dockerfile
# Builder: rust:1.100.1-bookworm (la versión de la CI); compila en la máquina que construye,
#          también para arm64 (compilación cruzada). Necesita BuildKit (Docker 23 o posterior)
# binary:  solo el binario (docker build --target binary --output type=local,dest=. .)
# Runtime: debian:bookworm-slim
# Licencias: /usr/share/doc/netwatch/
# Usuario no-root: netwatch (UID 1000)
# Healthcheck: wget /health
# Entrypoint: netwatch --config /data/netwatch.yaml
```

**Dependencias runtime instaladas**:
- `ca-certificates` (TLS para reqwest)
- `libsqlite3-0` (SQLite)
- `iputils-ping` (**requerido para ICMP**)
- `wget` (healthcheck)

**Permisos ICMP en contenedor**:
- El binario `ping` necesita la capacidad `NET_RAW`. Docker la da por defecto, y `compose.yaml` la pide por si el
  equipo la quita a todos. Solo hay que añadirla (`cap_add: [NET_RAW]`, o `--cap-add=NET_RAW`) si se arranca
  con `cap_drop: ALL`: sin ella, el check falla con `ping: Operation not permitted`.
- **Configuración**: compose monta `${NETWATCH_CONFIG_FILE:-./config.example.yaml}` como `/data/netwatch.yaml`. El ejemplo tiene `auth.tokens: {}` (toda la API devuelve 401): copia `config.example.yaml` a `config.yaml`, añade un token y arranca con `NETWATCH_CONFIG_FILE=./config.yaml docker compose --profile core up -d`.
- Los destinos SNMP/checks en redes privadas siguen bloqueados por SSRF: añade la red a `ssrf.allowed_cidrs`.

---

## Docker Compose

### Perfiles disponibles

| Perfil | Servicios | Uso |
|--------|-----------|-----|
| `core` | netwatch | Solo agente |
| `observability` | prometheus, grafana, alertmanager | Métricas + dashboards + alertas |
| `messaging` | kafka, kafka-ui | Event streaming (opcional) |
| `full` | Todos los anteriores | Stack completo |

**Activar perfil**:
```bash
docker compose --profile core up -d
docker compose --profile full up -d
```

Todos los servicios tienen perfil: sin ninguno, Compose no arranca nada («no service selected»). Un comando que nombra
el servicio, como `docker compose restart netwatch`, no lo necesita.

### Variables de entorno (`.env` para compose)

Crea `.env` en la raíz del proyecto (mismo que para binario nativo):

```bash
cp .env.example .env
# Edita con tus valores
```

**Variables usadas en `compose.yaml`**:
| Variable | Default | Descripción |
|----------|---------|-------------|
| `NETWATCH_PORT` | 8085 | Puerto host mapeado a 8080 del contenedor |
| `NETWATCH_LOG_LEVEL` | info | Log level |
| `TELEGRAM_BOT_TOKEN` | — | **Requerido si `telegram.enabled: true`** |
| `TELEGRAM_CHAT_ID` | — | **Requerido si `telegram.enabled: true`** |
| `TELEGRAM_ALLOWED_USER_IDS` | vacía | Quién puede preguntar al bot, con `telegram_bot.commands_enabled: true` |
| `TELEGRAM_API_BASE_URL` | vacía | Opcional: servidor propio de la Bot API (sustituye a `telegram.api_base_url`); `compose_smoke.sh` la apunta a su mock |
| `NETWATCH_DOWN_TELEGRAM` | true | Con las credenciales de Telegram, Alertmanager avisa en ese chat de que Netwatch está caído; `false` lo apaga ([detalles](OPERATIONS.md#alertmanager)) |
| `ANTHROPIC_API_KEY` | vacía | Clave de la API de Claude, con `assistant.enabled: true` |
| `ANTHROPIC_BASE_URL` | vacía | Opcional: otro sitio al que mandar las preguntas, como un proxy |
| `PROMETHEUS_PORT` | 9090 | Puerto Prometheus |
| `GRAFANA_PORT` | 3000 | Puerto Grafana |
| `GRAFANA_ADMIN_USER` | admin | User Grafana |
| `GRAFANA_ADMIN_PASSWORD` | admin | Pass Grafana |
| `GRAFANA_ANONYMOUS_ENABLED` | true | Acceso anónimo de solo lectura (rol Viewer) para ver los dashboards en la interfaz sin login; `false` exige iniciar sesión (dentro del marco) |
| `NETWATCH_GRAFANA_URL` / `NETWATCH_PROMETHEUS_URL` | vacío | URL que abre el navegador; vacío = mismo host que la interfaz, puertos 3000/9090. Defínelas si cambias `GRAFANA_PORT`/`PROMETHEUS_PORT` |
| `ALERTMANAGER_PORT` | 9093 | Puerto Alertmanager |
| `ALERTMANAGER_BIND` | 127.0.0.1 | Desde dónde se llega a él: solo desde este equipo, porque no pide contraseña y quien entra puede hacer que el bot escriba o silenciar el aviso de que Netwatch está caído. `0.0.0.0` lo abre a la red |
| `KAFKA_PORT` | 9092 | Puerto Kafka |
| `KAFKA_UI_PORT` | 8081 | Puerto Kafka UI |

> **Seguridad**: El `compose.yaml` usa `${VAR}` para inyectar secretos (no valores hardcodeados).

### Volúmenes y persistencia

| Volumen | Servicio | Contenido |
|---------|----------|-----------|
| `netwatch-data` | netwatch | `/data/netwatch.sqlite` (BD). Las migraciones van embebidas en el binario; un `/data/migrations` antiguo en el volumen se ignora |
| `prometheus-data` | prometheus | `/prometheus` (TSDB) |
| `grafana-data` | grafana | `/var/lib/grafana` (dashboards, users) |
| `alertmanager-data` | alertmanager | `/alertmanager` (silences, config) |
| `kafka-data` | kafka | `/var/lib/kafka/data` |

Backup y restauración de estos volúmenes (salvo Kafka, que netwatch no usa): `scripts/backup_stack.sh` y `scripts/restore_stack.sh`, descritos en [OPERATIONS.md](OPERATIONS.md#stack-backup-and-restore-docker-compose).

**Configuración netwatch**: se monta `./config.example.yaml` → `/data/netwatch.yaml:ro` (solo lectura). Para usar la tuya, copia la plantilla y di a Compose cuál montar (los tokens, en [AUTH.md](AUTH.md#docker-compose)):
```bash
cp config.example.yaml config.yaml
NETWATCH_CONFIG_FILE=./config.yaml docker compose --profile core up -d
```

### Red

- Red bridge `netwatch-network` (driver bridge, nombre fijo).
- Servicios se resuelven por nombre de contenedor (`netwatch`, `prometheus`, `grafana`, `alertmanager`, `kafka`).

---

## Comandos equivalentes CLI → Docker Compose

| Acción | CLI nativo | Docker Compose |
|--------|------------|----------------|
| **Descargar la última versión** | [Releases](OPERATIONS.md#releases) | `docker compose pull netwatch` |
| **Compilar imagen** | `cargo build --release` | `docker compose build netwatch` |
| **Arrancar (core)** | `./target/release/netwatch` | `docker compose --profile core up -d` |
| **Arrancar (full stack)** | N/A (múltiples procesos) | `docker compose --profile full up -d` |
| **Ver logs** | `journalctl -u netwatch` / stdout | `docker compose logs -f netwatch` |
| **Estado contenedor** | `systemctl status netwatch` | `docker compose ps` |
| **Parar** | `Ctrl+C` / `systemctl stop` | `docker compose --profile core stop` |
| **Parar y borrar** | N/A | `docker compose --profile core down` |
| **Actualizar imagen** | `cargo build --release` + restart | [Antes, una copia](OPERATIONS.md#upgrading). `docker compose --profile core pull && docker compose --profile core up -d` |
| **Ejecutar comando ad-hoc** | `netwatch monitor ping 1.2.3.4` | `docker compose run --rm netwatch monitor ping 1.2.3.4` |
| **Comprobar la configuración** | `netwatch config validate --config config.yaml` | `docker compose run --rm netwatch config validate --config /data/netwatch.yaml` |
| **Shell en contenedor** | N/A | `docker compose exec netwatch sh` |
| **Ver config renderizada** | `cat config.yaml` | `docker compose --profile full config` (¡muestra secretos interpolados!) |
| **Validar sintaxis compose** | N/A | `docker compose config -q` |

### Detalles de comandos ad-hoc

```bash
# Lo que ve el contenedor de la red
docker compose run --rm netwatch discover local

# Monitor ping
docker compose run --rm netwatch monitor ping 1.2.3.4

# Monitor TCP (funciona sin caps extra)
docker compose run --rm netwatch monitor tcp example.com 443

# Capacity report
docker compose run --rm netwatch capacity report --format json
```

> **Nota**: en un contenedor, `discover local` y el servidor ven las interfaces, las rutas y los vecinos del **contenedor**, no los del host. Para ver los del host, `docker run --rm --net=host ghcr.io/fel1pe01/netwatch:latest discover local` (con Docker Desktop, el host es su máquina virtual).

---

## Configuración recomendada para producción

### 1. Capacidades

Netwatch solo necesita `NET_RAW`, para `ping`. Con `cap_drop: [ALL]` y `cap_add: [NET_RAW]` en el servicio
funciona igual. Las capturas de paquetes (`capture`) necesitan además una imagen con `tcpdump`: ver
[OPERATIONS.md](OPERATIONS.md#in-a-container).

### 2. Bind seguro (no 0.0.0.0 expuesto directamente)

El `compose.yaml` usa `0.0.0.0:8080` interno + mapeo `${NETWATCH_PORT:-8085}:8080`.
- En producción: activa `tls.enabled` (monta el certificado y la clave, p. ej. en
  `/data/certs`, ver `docs/CONFIGURATION.md`, sección TLS) o usa un reverse proxy
  (Traefik, nginx) que termine TLS. Tras un proxy, declara **su dirección** en
  `rate_limit.trusted_proxies` (dale una fija con `ipv4_address`), no la red de Docker entera, y no
  publiques el puerto de netwatch: lo que entra por un puerto publicado puede llegar con la dirección de la
  puerta de enlace de esa red, y si está declarada, quien pregunta elige quién dice que es.
- Con `tls.enabled` el `healthcheck` de `compose.yaml` y el `HEALTHCHECK` del
  `Dockerfile`, que piden `http://localhost:8080/health`, fallan: cámbialos a
  `wget --no-verbose --tries=1 --spider --no-check-certificate https://localhost:8080/health`
  (o a `--ca-certificate=/data/certs/ca.pem`). Con mTLS, el health check necesita
  además un certificado de cliente.
- No expongas puerto 8080/8085 directamente a Internet sin auth + TLS.

### 3. Secrets management

- **No** uses `.env` en producción con Docker Swarm/K8s — usa `docker secret` o `external: true` en compose.
- Para compose standalone: `.env` con permisos 600, fuera de repo.

### 4. Resource limits (ya en compose.yaml)

```yaml
deploy:
  resources:
    limits:
      cpus: '1'
      memory: 512M
    reservations:
      cpus: '0.25'
      memory: 128M
```

---

## Validación de sintaxis

```bash
# Valida compose.yaml sin interpolar secretos
docker compose config -q
# Exit code 0 = OK, >0 = error
```

---

## Troubleshooting

| Problema | Causa | Solución |
|----------|-------|----------|
| `ping: Operation not permitted` | Falta `CAP_NET_RAW` | Añadir `cap_add: [NET_RAW]` en compose |
| `netwatch.sqlite: database is locked` | Múltiples instancias mismo vol | Usar un solo replica; WAL mode ayuda pero no elimina |
| `Connection refused` a prometheus/grafana | Servicio no levantado | `docker compose ps` ver salud; `depends_on` no garantiza readiness |
| Grafana en blanco dentro de la interfaz (`no incrustable`) | Contenedor creado antes de `GF_SECURITY_ALLOW_EMBEDDING=true` | `docker compose --profile observability up -d grafana` |
| `netwatch-kafka` se reinicia sin parar, con `Invalid cluster.id` | La imagen de Kafka de la versión 0.1.0 guardaba mal el identificador de sus datos, y las nuevas no lo aceptan | [Corregirlo](OPERATIONS.md#upgrading), o no arrancar Kafka: netwatch no lo usa |
| Un cambio en la configuración no se aplica | Se lee al arrancar | `docker compose restart netwatch`. Para `auth`, `rate_limit` y el certificado TLS basta `docker compose --profile core kill -s HUP netwatch` ([límites en Compose](OPERATIONS.md#changing-the-configuration-without-a-restart)). Si cambia una variable, `docker compose --profile core up -d netwatch` |
| Telegram no envía | Vars no inyectadas | Verificar `.env` y las variables `TELEGRAM_*` del servicio `netwatch` en `compose.yaml`; más en [TELEGRAM.md](TELEGRAM.md#si-algo-no-va) |

---

## Resumen de verificaciones

`./scripts/compose_smoke.sh` levanta el stack entero en una copia aislada y repite casi todas.

| Check | Estado |
|-------|--------|
| `docker compose config -q` | ✅ 2026-12-25 |
| Construir la imagen con el `Dockerfile` (amd64) | ✅ 2026-12-25, y el stack entero funciona con ella |
| `docker compose --profile core up -d` | ✅ 2026-12-22 (`healthy`, sobre un volumen anterior: aplicó las migraciones pendientes y conservó los datos) |
| Healthcheck `/health` en contenedor | ✅ 2026-12-25 |
| ICMP | ✅ 2026-12-25: con las capacidades de Docker por defecto y con `NET_RAW` a secas; sin ella falla y lo dice |
| Actualizar un stack de la 0.1.0 con datos, y volver atrás con la copia ([pasos](OPERATIONS.md#upgrading)) | ✅ 2026-12-28 (en GitHub, con la imagen publicada: al actualizar no se pierde nada; la copia no incluye Kafka) |
| Persistencia SQLite en volumen | ✅ 2026-12-22 (14/14 migraciones; dispositivos desde 2026-10-21 conservados) |
| Prometheus + Grafana + Alertmanager (`observability`) | ✅ 2026-12-25: Prometheus lee a Netwatch, Grafana tiene los dashboards y sus datos, y Alertmanager entrega en Netwatch y en un Telegram simulado. Integrados en la interfaz web, el 2026-12-22 |
| Kafka (`messaging`) | Arranca con su interfaz (2026-12-25); Netwatch no lo usa |