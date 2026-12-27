# Setup Guide

> **Estado**: verificado el 2026-12-18 ejecutando el binario release (`netwatch --help`, servidor + `curl`). Para una lista rápida de comandos ver [COMMANDS.md](COMMANDS.md).

---

## Requisitos previos

| Requisito | Versión mínima | Verificación | Notas |
|-----------|----------------|--------------|-------|
| Rust toolchain | 1.100.1, la de la CI: es la única que se prueba | ✅ | `cargo --version` |
| Linux / WSL2, Windows 10 u 11, o macOS | kernel 5.10+ en Linux | ✅ Linux y Windows 10; macOS 15, solo en la CI | Diferencias entre ellos, en [Windows y macOS](#windows-y-macos) |
| `ping` (iputils-ping) | cualquiera | ✅ código | Requerido para ICMP; el Dockerfile lo instala. Windows y macOS ya lo traen |
| Compilador de C | cualquiera | ✅ | Para SQLite y el cifrado, que van dentro del binario: `gcc` en Linux, Visual Studio Build Tools en Windows, `xcode-select --install` en macOS |
| Docker + Compose | 20.10+ / 2.0+ | ✅ 2026-12-22 ([DOCKER.md](DOCKER.md#resumen-de-verificaciones)) | Solo para despliegue en contenedor; perfil `core`, `observability`, `messaging`, `full` |

---

## Compilación

```bash
# Build release (optimizado)
cargo build --locked --release
```

- **Binario resultante**: `target/release/netwatch` (en Windows, `netwatch.exe`)
- **Dependencias dinámicas**: solo las bibliotecas del sistema (`ldd target/release/netwatch`). SQLite y las
  migraciones van dentro: se puede copiar a otra máquina y ejecutarlo desde cualquier directorio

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
  interval: 60                      # Segundos entre sondeos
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

4. Mira que esté bien escrito: `./target/release/netwatch config validate --config config.yaml`.
5. Arranca Netwatch o, si ya estaba en marcha, `pkill -HUP -x netwatch` (en Windows, reinícialo). Envía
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

## Windows y macOS

Es el mismo programa, con la misma configuración, API, interfaz web y bot de Telegram. No hace falta Docker ni
WSL. De hecho, en un contenedor de Docker Desktop Netwatch no ve la red de tu equipo, sino la de una máquina
virtual: para vigilar un Windows o un Mac hay que ejecutarlo en él.

### Lo que cambia

| | Linux | macOS | Windows |
|---|---|---|---|
| De dónde salen interfaces, rutas y vecinos | `/sys`, `/proc` y netlink | `ifconfig`, `netstat`, `arp` y `ndp` | La API de Windows, `route print` y `netsh` |
| VLAN del propio equipo | Sí | Sí | No: cada controlador las crea a su manera |
| Cuándo se vio a un vecino | Sí | En IPv6 sí; en IPv4, solo que fue hace menos de 20 minutos (sale `0 s`) | Solo si responde ahora. Eso lo dice con palabras, y Netwatch solo entiende las inglesas y las españolas: en otro idioma, cuenta como presente todo el que Windows recuerde, aunque ya no esté |
| Ping | Con decimales | Con decimales | En milisegundos enteros; por debajo de uno, 0,5 |
| Un puerto cerrado | Se sabe al momento | Se sabe al momento | Windows tarda unos dos segundos en decirlo: con un `timeout_ms` menor, el check falla igual, pero dice `timeout` |
| [Captura de paquetes](OPERATIONS.md#packet-captures) | Con `tcpdump` | Con el `tcpdump` del sistema, que allí solo captura como root: a mano, con `sudo netwatch capture` | No. Si se activa, Netwatch no arranca |
| Cambiar la configuración sin reiniciar | `SIGHUP` | `SIGHUP` | No: hay que reiniciar |
| Pararlo en orden | Ctrl+C o `SIGTERM` | Ctrl+C o `SIGTERM` | Ctrl+C, Ctrl+Inter, cerrar la ventana o apagar el equipo |
| [Backups](OPERATIONS.md#backup-and-recovery) (`scripts/backup.sh`) | Sí | Sí | Desde Git Bash |

**Qué se ha comprobado.** En Linux, todo. En un Windows 10 de 64 bits en español, los tests y el binario
(compilado desde WSL, con MinGW). Con cada cambio, la CI ejecuta los tests en un Windows Server 2025, con el
compilador de Microsoft, y en un macOS 15 con procesador Intel; en este, también el E2E y el simulacro de backup
(job `systems`). En un Mac con procesador de Apple pasa el E2E su binario, con cada versión y cada ensayo de una; los
tests también pasaban allí, donde los ejecutaba la CI hasta el 2026-12-27. Fuera de la CI nadie lo ha usado en un Mac:
queda por probar allí lo que pide permisos (capturas como root, la red local) y el servicio.

### Windows

Compilarlo necesita [Rust](https://rustup.rs) (el instalador ofrece también las Build Tools de Visual Studio) y
[Git](https://git-scm.com). En PowerShell:

```powershell
cd $HOME                                                         # una carpeta que otros usuarios no leen
git clone https://github.com/fel1pe01/netwatch
cd netwatch
cargo build --locked --release
Copy-Item config.example.yaml config.yaml
python scripts\api_token.py create admin --role administrator   # o a mano: docs/AUTH.md
.\target\release\netwatch.exe --config config.yaml
```

Después, abre `http://127.0.0.1:8080/` y entra con el token, que está en `.env`.

- **Secretos:** `.env` y la base de datos tienen los permisos de su carpeta. La de tu usuario no la leen los
  demás; una nueva en `C:\`, sí. `icacls .env` dice quién puede leerlo.
- **Rutas en `config.yaml`:** escríbelas con `/` (`"C:/netwatch/netwatch.sqlite"`). Entre comillas dobles, YAML
  toma `\` por el principio de un carácter especial y Netwatch no arranca.
- **El puerto 8080** lo usan muchos programas. Si está ocupado, Netwatch no arranca y lo dice: pon otro en
  `agent.listen` (`"127.0.0.1:8090"`).
- **Cortafuegos:** no pregunta nada mientras Netwatch solo escuche en `127.0.0.1`. Para entrar desde otro equipo,
  o recibir traps o NetFlow, hay que permitir el puerto (como administrador):
  `New-NetFirewallRule -DisplayName Netwatch -Direction Inbound -Protocol UDP -LocalPort 2055 -Action Allow`.
- **Nombres de las interfaces:** los de Windows (`Wi-Fi`, `Ethernet`). `netwatch discover local` los muestra.

También se puede compilar desde WSL, y el resultado es un `.exe` que no necesita instalar nada en Windows:

```bash
sudo apt install gcc-mingw-w64-x86-64
rustup target add x86_64-pc-windows-gnu
cargo build --locked --release --target x86_64-pc-windows-gnu

dir=/mnt/c/Users/TU_USUARIO/netwatch
mkdir -p "$dir"
cp target/x86_64-pc-windows-gnu/release/netwatch.exe "$dir/"
cp config.example.yaml "$dir/config.yaml"
scripts/api_token.py --config "$dir/config.yaml" --env-file "$dir/.env" create admin --role administrator
```

Y en PowerShell: `cd $HOME\netwatch` y `.\netwatch.exe --config config.yaml`.

### macOS

```bash
xcode-select --install                                    # el compilador de C
curl --proto '=https' -sSf https://sh.rustup.rs | sh      # Rust
git clone https://github.com/fel1pe01/netwatch && cd netwatch
cargo build --locked --release
cp config.example.yaml config.yaml
./scripts/api_token.py create admin --role administrator
./target/release/netwatch --config config.yaml
```

Desde macOS 15, el sistema puede pedir permiso para que un programa acceda a la red local. Sin él fallan los checks
a direcciones de tu red: se concede en Ajustes del Sistema → Privacidad y seguridad → Red local.

### Arrancar con el sistema

Con systemd, launchd o el Programador de tareas: [OPERATIONS.md](OPERATIONS.md#running-as-a-service).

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
y el certificado TLS; lo demás, y todo en Windows, necesita un reinicio
([OPERATIONS.md](OPERATIONS.md#changing-the-configuration-without-a-restart)).

---

## Comprobar la instalación

En Linux y macOS:

```bash
./scripts/e2e_smoke.sh                # con el binario release y el puerto 8080 libre
./scripts/check.sh --skip-docker      # lo que comprueba la CI, salvo lo que necesita Docker
```
