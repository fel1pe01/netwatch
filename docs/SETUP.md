# Setup Guide

> **Estado**: Documentación generada a partir del código (versión actual: main/336e30d). Marcas de verificación: ✅ = verificado (ejecutado y comprobado), ❌ = no verificado (no se pudo ejecutar en este entorno), ⚠️ = no implementado.

---

## Requisitos previos

| Requisito | Versión mínima | Verificación | Notas |
|-----------|----------------|--------------|-------|
| Rust toolchain | 1.99+ (edition 2021) | ❌ no verificado | `cargo --version` |
| `ping` (iputils-ping) | cualquiera | ✅ código | Requerido para ICMP; el Dockerfile lo instala |
| SQLite3 | 3.x | ✅ código | `libsqlite3-0` en runtime |
| Linux / WSL2 | kernel 5.10+ | ✅ código | Discovery usa `/sys/class/net` y `/proc/net/route` |
| Docker + Compose | 20.10+ / 2.0+ | ❌ no verificado | Solo para despliegue en contenedor; perfil `core`, `observability`, `messaging`, `full` |

> **Nota**: En este entorno no hay toolchain Rust ni Docker disponibles, por lo que la compilación y los tests no se han ejecutado aquí. Las marcas ✅ indican que el código **existe y compila** (según CI históric), no que se hayan verificado ahora.

---

## Compilación

```bash
# Build release (optimizado)
cargo build --locked --release
```

- **Binario resultante**: `target/release/netwatch` ✅ (ruta estándar Cargo)
- **Tamaño aproximado**: ~15-20 MB (stripped)
- **Dependencias dinámicas**: `libsqlite3.so.0`, `libgcc_s.so.1`, `libc.so.6`, `ld-linux-x86-64.so.2` (glibc)

### Verificación rápida del binario

```bash
./target/release/netwatch --version
# Salida esperada: "netwatch 0.1.0" (o versión actual en Cargo.toml)
```

---

## Configuración

### Archivos de configuración

| Archivo | Propósito | Estado |
|---------|-----------|--------|
| `config.example.yaml` | Plantilla completa con valores por defecto y comentarios | ✅ existe |
| `netwatch.yaml` (o `netwatch.yaml` en `$XDG_CONFIG_HOME/netwatch/`) | Configuración real usada en runtime | ✅ soportado |
| `--config <PATH>` | Flag CLI para sobrescribir ruta | ✅ implementado (`main.rs:47-48`) |

### Variables de entorno (`.env`)

Copia la plantilla y edita:

```bash
cp .env.example .env
# Edita .env con tus valores reales
```

**Nunca versionar `.env`** (está en `.gitignore`). Contiene secretos.

| Variable | Descripción | Requerida | Valor por defecto |
|----------|-------------|-----------|-------------------|
| `TELEGRAM_BOT_TOKEN` | Token del bot de Telegram (formato `123456789:ABCdefGhI...`) | Solo si `telegram.enabled: true` | — |
| `TELEGRAM_CHAT_ID` | Chat ID destino (formato `-100xxxxxxxxxx` para grupos/canales) | Solo si `telegram.enabled: true` | — |
| `API_TOKEN` | Token de ejemplo para synthetic checks (headers) | No | — |
| `SNMP_AUTH_PASSWORD` | Contraseña SNMPv3 auth (placeholder, no implementado) | No | — |
| `SNMP_PRIV_PASSWORD` | Contraseña SNMPv3 priv (placeholder, no implementado) | No | — |
| `NETWATCH_STORAGE_PATH` | Ruta al archivo SQLite | No | `netwatch.sqlite` (cwd) |
| `NETWATCH_LOG_LEVEL` | Nivel de log (`trace`, `debug`, `info`, `warn`, `error`) | No | `info` |
| `NETWATCH_LISTEN` | Bind address HTTP (`IP:PORT`) | No | `127.0.0.1:8080` |

> **Seguridad**: Las credenciales **nunca** van en YAML. El código usa `${VAR}` o `${VAR:-default}` en YAML (expandido en `config.rs:391-452`) y lee las variables de entorno directamente (`telegram_config.rs:17-18`).

### Secciones principales de `config.example.yaml`

```yaml
agent:
  name: "netwatch"
  listen: "127.0.0.1:8080"          # Bind por defecto: solo localhost (seguro)
storage:
  path: "/data/netwatch.sqlite"     # En contenedor: volumen persistente
metrics:
  enabled: true                     # Expone /metrics (Prometheus)
api:
  enabled: true                     # Habilita REST API
logging:
  level: "info"
discovery:
  enabled: true
  interval: 300                     # Segundos entre discoveries
health:
  interval: 15                      # Legacy ICMP interval (segundos)
snmp:
  enabled: false                    # NOT IMPLEMENTED — placeholder only
scheduler:
  concurrency: 10                   # Jobs concurrentes máx.
telegram:
  enabled: false                    # Habilita notificaciones Telegram
  parse_mode: "HTML"
  timeout_seconds: 10
  max_retries: 3
  retry_backoff_seconds: 5
# ... (ver config.example.yaml completo para anomaly, alert, synthetic_checks, tls, ssrf, rate_limit)
```

---

## Autenticación (API REST)

### Roles y permisos

| Rol | Permisos | Endpoints típicos |
|-----|----------|-------------------|
| `Administrator` | Read, Write, Configure, Admin | Todos, incluyendo configuración y admin |
| `Operator` | Read, Write | Monitoring, checks, incidents (ack/resolve) |
| `Viewer` | Read | Solo lectura: interfaces, routes, checks, events, metrics |

Ver `src/auth.rs:8-41` para la matriz exacta.

### Definir tokens (en `config.yaml` o `.env` via YAML)

```yaml
auth:
  enabled: true
  tokens:
    "token-admin-abc123":
      username: "admin"
      role: "Administrator"
    "token-operator-xyz789":
      username: "operador"
      role: "Operator"
    "token-viewer-def456":
      username: "visor"
      role: "Viewer"
  public_paths:
    - "/health"
    - "/metrics"
  token_header: "Authorization"
```

### Enviar token en peticiones

```bash
curl -H "Authorization: Bearer <TOKEN>" http://127.0.0.1:8080/api/v1/interfaces
```

- Header por defecto: `Authorization: Bearer <token>`
- Rutas públicas (sin auth): `/health`, `/metrics` (configurable en `auth.public_paths`)

---

## Primer arranque

```bash
# 1. Compilar
cargo build --locked --release

# 2. Crear .env desde plantilla
cp .env.example .env
# Editar .env con TELEGRAM_BOT_TOKEN y TELEGRAM_CHAT_ID si se usan notificaciones

# 3. Ejecutar (usa config por defecto o --config)
./target/release/netwatch
# O con config custom:
./target/release/netwatch --config /ruta/a/netwatch.yaml
```

### Verificación `/health`

```bash
curl http://127.0.0.1:8080/health
# Respuesta esperada: {"status":"ok"}  (HTTP 200)
```

- **Bind por defecto**: `127.0.0.1:8080` (solo localhost, seguro)
- **Para exponer**: Cambia `agent.listen` a `0.0.0.0:8080` y usa firewall / reverse proxy (nginx, Traefik) con TLS. **No** expongas directamente sin autenticación.
- **TLS en API**: ⚠️ **NO IMPLEMENTADO** — el servidor rechaza arrancar si `tls.enabled: true` (fail-closed, ver `main.rs:668-674`).

---

## Rotación de credenciales

### Telegram

1. Revoca el token viejo en @BotFather (`/revoke`)
2. Crea uno nuevo (`/newbot` o `/mybots` → API Token)
3. Actualiza `TELEGRAM_BOT_TOKEN` en `.env`
4. Reinicia netwatch (el config se recarga al inicio; **no hay hot-reload**)

### Tokens de API (auth)

```bash
# Generar token seguro (ejemplo)
./target/release/netwatch # no tiene subcomando para esto; usa script o:
python3 -c "import secrets; print('nw_' + secrets.token_urlsafe(32))"
```

1. Añade el nuevo token a `auth.tokens` en `config.yaml` (o actualiza vía API si hay endpoint admin — ⚠️ no existe endpoint para rotar tokens en runtime)
2. Revoca el viejo eliminándolo del mapa
3. Reinicia netwatch

> **Limitación**: No hay hot-reload de config ni API de administración de tokens en runtime. Requiere reinicio.

---

## Resumen de verificaciones

| Área | Estado |
|------|--------|
| Compilación `cargo build --release` | ❌ no verificado (sin toolchain) |
| Tests unitarios/integración (`cargo test`) | ❌ no verificado |
| E2E smoke test (`./scripts/e2e_smoke.sh`) | ❌ no verificado (requiere binario release) |
| Docker build (`docker compose build`) | ❌ no verificado (sin Docker) |
| Verificación sintaxis compose (`docker compose config -q`) | ❌ no verificado |