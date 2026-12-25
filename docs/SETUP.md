# Setup Guide

> **Estado**: verificado el 2026-12-18 ejecutando el binario release (`netwatch --help`, servidor + `curl`). Para una lista rápida de comandos ver [COMMANDS.md](COMMANDS.md).

---

## Requisitos previos

| Requisito | Versión mínima | Verificación | Notas |
|-----------|----------------|--------------|-------|
| Rust toolchain | 1.100.1, la de la CI: es la única que se prueba | ✅ | `cargo --version` |
| `ping` (iputils-ping) | cualquiera | ✅ código | Requerido para ICMP; el Dockerfile lo instala |
| SQLite3 | 3.x | ✅ código | `libsqlite3-0` en runtime |
| Linux / WSL2 | kernel 5.10+ | ✅ código | Discovery usa `/sys/class/net` y `/proc/net/route` |
| Docker + Compose | 20.10+ / 2.0+ | ✅ 2026-12-22 ([DOCKER.md](DOCKER.md#resumen-de-verificaciones)) | Solo para despliegue en contenedor; perfil `core`, `observability`, `messaging`, `full` |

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
| `config.yaml` | Tu configuración, copia de la plantilla. Está en `.gitignore` y solo se lee si se pasa con `--config` | la creas tú |
| `--config <PATH>` | Opción con la ruta del archivo; sin ella no se lee ninguno | ✅ implementado |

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
| `TELEGRAM_ALLOWED_USER_IDS` | Quién puede preguntar al bot: números de usuario separados por comas ([TELEGRAM.md](TELEGRAM.md)) | Solo si `telegram_bot.commands_enabled: true` | — |
| `ANTHROPIC_API_KEY` | Clave de la API de Claude, para el modelo que contesta en el bot ([TELEGRAM.md](TELEGRAM.md#activarlo)) | Solo si `assistant.enabled: true` y no hay sesión de `ant auth login` | — |
| `API_TOKEN` | Token de ejemplo para synthetic checks (headers) | No | — |
| `SNMP_COMMUNITY`, `SNMP_AUTH_PASSWORD`, `SNMP_PRIV_PASSWORD` | Credenciales SNMP de los dispositivos, si `snmp.targets` las referencia con `${VAR}` | No | — |
| `SNMP_TRAP_COMMUNITY`, `SNMP_TRAP_AUTH_PASSWORD`, `SNMP_TRAP_PRIV_PASSWORD` | Credenciales de los traps e informs, si `snmp.traps` las referencia | No | — |
| `NETWATCH_STORAGE_PATH` | Ruta al archivo SQLite | No | `netwatch.sqlite` (cwd) |
| `NETWATCH_LOG_LEVEL` | Nivel de log (`trace`, `debug`, `info`, `warn`, `error`) | No | `info` |
| `NETWATCH_LISTEN` | Bind address HTTP (`IP:PORT`) | No | `127.0.0.1:8080` |

> **Seguridad**: Las credenciales **nunca** van en YAML. El código usa `${VAR}` o `${VAR:-default}` en YAML y lee las credenciales de Telegram directamente del entorno.

### Secciones principales de `config.example.yaml`

```yaml
agent:
  name: "netwatch"
  listen: "127.0.0.1:8080"          # Bind por defecto: solo localhost (seguro)
storage:
  path: "netwatch.sqlite"           # Relativa al directorio actual; en Docker, /data (volumen)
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
  enabled: false                    # Sondeo de los equipos de snmp.targets
scheduler:
  concurrency: 10                   # Jobs concurrentes máx.
telegram:
  enabled: false                    # Avisa de las incidencias en Telegram
  timezone: "UTC"                   # Zona IANA de las horas de los mensajes
telegram_bot:
  commands_enabled: false           # Contesta en el chat, con botones
# ... (ver config.example.yaml completo para anomaly, alert, synthetic_checks, tls, ssrf, rate_limit)
```

---

## Autenticación (API REST)

Guía completa (generar, registrar, usar, rotar y diagnosticar tokens):
**[AUTH.md](AUTH.md)**; para entrar en la interfaz web, su sección
[Crear un token y usarlo en la web](AUTH.md#crear-un-token-y-usarlo-en-la-web).
De forma automática:

```bash
./scripts/api_token.py create admin --role administrator
./target/release/netwatch --config config.yaml     # desde la raíz del repo
./scripts/api_token.py verify admin
```

A mano:

1. Genera un token: `python3 -c "import secrets; print('nw_' + secrets.token_urlsafe(32))"`.
   No hay comando ni endpoint de Netwatch que los emita.
2. Guárdalo en el entorno (por ejemplo, `NETWATCH_ADMIN_TOKEN` en `.env`; Netwatch
   lo carga desde el directorio de trabajo).
3. Regístralo en `config.yaml` sin escribir el valor:

```yaml
auth:
  enabled: true
  tokens:
    "${NETWATCH_ADMIN_TOKEN}":
      username: "admin"
      role: "administrator"            # administrator | operator | viewer (minúsculas)
      permissions: ["Read", "Write", "Configure", "Admin"]   # obligatorio
```

4. Arranca Netwatch o, si ya estaba en marcha, `pkill -HUP -x netwatch`. Envía
   `Authorization: Bearer <token>`:

```bash
curl -H "Authorization: Bearer $NETWATCH_ADMIN_TOKEN" http://127.0.0.1:8080/api/v1/interfaces
```

La auth está **activada por defecto**: sin tokens, todo `/api/v1/*` devuelve
`401`. `/health` y `/metrics` son públicas (`auth.public_paths`). `viewer`
solo puede leer (sin MAC). `operator` y `administrator` además gestionan
incidentes, silencios y envíos a Telegram. Solo `administrator` captura
paquetes. La matriz exacta está en [AUTH.md](AUTH.md#roles).

---

## Primer arranque

```bash
# 1. Compilar
cargo build --locked --release

# 2. Crear .env desde plantilla (opcional con config.example.yaml; las variables solo se exigen si tu YAML usa ${VAR} sin valor por defecto)
cp .env.example .env

# 3. Copiar la config de ejemplo y añadir un token en auth.tokens
cp config.example.yaml config.yaml

# 4. Ejecutar (desde la raíz del repo para que cargue el .env; las migraciones van embebidas)
./target/release/netwatch --config config.yaml
```

### Verificación `/health`

```bash
curl http://127.0.0.1:8080/health
# Respuesta esperada: {"status":"ok"}  (HTTP 200)
```

- **Bind por defecto**: `127.0.0.1:8080` (solo localhost, seguro)
- **Para exponer**: Cambia `agent.listen` a `0.0.0.0:8080` y usa firewall / reverse proxy (nginx, Traefik) con TLS. **No** expongas directamente sin autenticación.
- **TLS en API**: `tls.enabled: true` sirve HTTPS en el mismo puerto (mTLS opcional con `require_client_auth`). Si el certificado o la clave no cargan, el servidor no arranca (fail-closed). Ver `docs/CONFIGURATION.md`, sección TLS.

---

## Rotación de credenciales

### Telegram

1. Revoca el token viejo en @BotFather (`/revoke`)
2. Crea uno nuevo (`/newbot` o `/mybots` → API Token)
3. Actualiza `TELEGRAM_BOT_TOKEN` en `.env`
4. Reinicia netwatch: las credenciales de Telegram solo se leen al arrancar

### Tokens de API (auth)

Añade el token nuevo como otra entrada de `auth.tokens`, haz que Netwatch lo lea
(`pkill -HUP -x netwatch`), cambia los clientes, elimina la entrada vieja y envía
la señal otra vez. Detalle en [AUTH.md](AUTH.md#rotar-y-revocar).

`SIGHUP` aplica sin reiniciar los tokens, el nivel de log, el límite de peticiones
y el certificado TLS; lo demás necesita un reinicio
([OPERATIONS.md](OPERATIONS.md#changing-the-configuration-without-a-restart)).

---

## Comprobar la instalación

```bash
./scripts/e2e_smoke.sh                # con el binario release y el puerto 8080 libre
./scripts/check.sh --skip-docker      # todo lo que comprueba la CI, sin Docker
```
