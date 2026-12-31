# Tokens de API

Netwatch protege `/api/v1/*` (y por tanto la interfaz web) con tokens
**Bearer**. La autenticación está activada por defecto y, mientras no definas
ningún token, todas esas rutas responden `401`.

> **Netwatch no tiene ningún endpoint que emita tokens.** Un token es un
> secreto aleatorio que se guarda en el `.env` y se registra en `auth.tokens`
> de la configuración. Netwatch solo lo compara con la cabecera de cada
> petición. Los tokens se leen al arrancar y con `SIGHUP`: un alta, una baja o
> un cambio vale desde entonces, sin reiniciar (en Docker hay que recrear el
> contenedor).

Para entrar en la interfaz web con un token propio, sigue
[Crear un token y usarlo en la web](#crear-un-token-y-usarlo-en-la-web). Para
una prueba rápida no necesitas nada: `./scripts/web_demo.sh` genera un token
temporal (o usa `NETWATCH_WEB_TOKEN` del `.env`) y lo imprime. Ver
[WEB.md](WEB.md).

## Crear un token y usarlo en la web

Todo desde la raíz del repositorio. Comprobado el 2026-12-22 con el binario
release, `scripts/web_demo.sh` y Chromium (en Docker Compose se comprobó la
configuración resultante con `docker compose --profile core config`).

### 1. Crear el token

```bash
./scripts/api_token.py create web --role operator
```

```text
✓ Token creado: NETWATCH_WEB_TOKEN (usuario web, rol operator)
  .env:   /ruta/netwatch/.env
  config: /ruta/netwatch/config.yaml (auth.tokens → "${NETWATCH_WEB_TOKEN}")
  Valor:  nw_…
  Vale desde que Netwatch lo lea (pkill -HUP -x netwatch, o reinícialo); después: verify web
```

- El nombre `web` da la variable `NETWATCH_WEB_TOKEN`, la misma que usa
  `scripts/web_demo.sh`. El valor queda en `.env` (permisos `600`) y en
  `config.yaml` solo la referencia `"${NETWATCH_WEB_TOKEN}"`.
- Elige el rol según lo que vayas a hacer en la web:

  | Rol | En la web puede |
  |-----|-----------------|
  | `viewer` (por defecto) | Ver todo: resumen, topología, inventario, checks, incidentes, Grafana/Prometheus, ping y TCP |
  | `operator` | Además reconocer, resolver y cerrar incidentes, confirmar hipótesis de causa raíz, crear y cancelar silencios, comprobar algo sin esperar a su turno y enviar mensajes a Telegram |
  | `administrator` | Lo mismo que `operator`, y las capturas de paquetes |

- Si ya existe, `create` se niega: usa `rotate web` para cambiar el valor o
  `revoke web --yes` para borrarlo.

### 2. Arrancar Netwatch, o hacer que lea el token

Si ya estaba en marcha con ese `config.yaml`, basta con que lo lea otra vez:

```bash
pkill -HUP -x netwatch
```

Si no, elige una forma de arrancarlo:

| Forma | Comando | Abre |
|-------|---------|------|
| Binario local (usa tu `config.yaml`; el `.env` se carga automáticamente) | `cargo build --release && ./target/release/netwatch --config config.yaml` | `http://127.0.0.1:8080/` |
| Demo (`scripts/web_demo.sh`; config temporal propia, coge `NETWATCH_WEB_TOKEN` del `.env`) | `./scripts/web_demo.sh` | `http://127.0.0.1:18080/` |
| Docker Compose | ver más abajo | `http://localhost:8085/` |

En la demo el rol lo fija `--role` (por defecto `operator`), no `config.yaml`.

**Docker Compose.** El contenedor no lee tu `.env` ni tu `config.yaml` por sí
solo. Una sola vez:

```bash
echo 'NETWATCH_CONFIG_FILE=./config.yaml' >> .env   # montar tu config en vez del ejemplo
cat > compose.override.yaml <<'EOF'
services:
  netwatch:
    environment:
      - NETWATCH_WEB_TOKEN=${NETWATCH_WEB_TOKEN:?falta NETWATCH_WEB_TOKEN en .env (./scripts/api_token.py create web --role operator)}
EOF
```

Compose fusiona `compose.override.yaml` automáticamente con `compose.yaml`; el
archivo solo contiene la referencia, no el valor. Después, y cada vez que
crees o rotes el token:

```bash
docker compose --profile core up -d netwatch   # recrea el contenedor si cambió el valor
```

### 3. Comprobarlo

```bash
./scripts/api_token.py verify web                               # binario local (8080)
./scripts/api_token.py verify web --url http://127.0.0.1:18080  # demo
./scripts/api_token.py verify web --url http://localhost:8085   # Docker Compose
```

```text
✓ NETWATCH_WEB_TOKEN: aceptado por http://127.0.0.1:8080. Rol: operator o administrator (lectura y escritura)
```

Si responde `401`, Netwatch no ha leído la configuración desde que creaste el
token (o, en Docker, falta alguno de los dos pasos de arriba).

### 4. Copiar el valor

`create` lo imprime una vez. Para volver a verlo:

```bash
grep '^NETWATCH_WEB_TOKEN=' .env | cut -d= -f2-
```

En WSL puedes copiarlo al portapapeles de Windows sin mostrarlo en pantalla:

```bash
grep '^NETWATCH_WEB_TOKEN=' .env | cut -d= -f2- | tr -d '\n' | clip.exe
```

`./scripts/api_token.py list` solo muestra los 4 últimos caracteres, útil para
comprobar cuál tienes sin revelarlo.

### 5. Entrar en la web

1. Abre la dirección del paso 2.
2. Pega el valor en **Token de API** (deja **Cabecera** en `Authorization`) y
   pulsa **Conectar**. Arriba a la derecha pasa de *Error de consulta* (HTTP
   401) a **Conectado**.
3. Opcional: **Recordar en esta pestaña** lo conserva al recargar, hasta cerrar
   la pestaña (`sessionStorage`). No lo marques en equipos compartidos.

Con el mismo valor puedes llamar a la API:
`curl -H "Authorization: Bearer $(grep '^NETWATCH_WEB_TOKEN=' .env | cut -d= -f2-)" http://127.0.0.1:8080/api/v1/devices`.

### Cambiarlo o quitarlo

```bash
./scripts/api_token.py rotate web        # nuevo valor
./scripts/api_token.py revoke web --yes  # lo borra de .env y config.yaml
pkill -HUP -x netwatch                   # hasta aquí vale lo anterior
```

En Docker, en lugar del último comando, `docker compose --profile core up -d
netwatch`. Tras rotar, vuelve a pegar el valor nuevo en la web.

## Forma rápida: `scripts/api_token.py`

El script hace los pasos manuales de la sección siguiente. Solo necesita
Python 3 (biblioteca estándar) y trabaja por defecto con `config.yaml` y `.env`
de la raíz del repositorio (`--config` y `--env-file` para otros):

```bash
./scripts/api_token.py create admin --role administrator   # genera, guarda en .env y registra
./target/release/netwatch --config config.yaml              # arranca desde la raíz
./scripts/api_token.py verify admin                         # ¿lo acepta? ¿qué rol tiene?
```

| Subcomando | Qué hace |
|------------|----------|
| `create NOMBRE [--role viewer\|operator\|administrator\|agent] [--username U] [--site S] [--quiet]` | Genera `nw_` + 256 bits aleatorios, lo añade al `.env` como `NETWATCH_<NOMBRE>_TOKEN` (permisos `600`) y añade la entrada `"${NETWATCH_<NOMBRE>_TOKEN}"` a `auth.tokens`. Si no existe `config.yaml`, lo crea a partir de `config.example.yaml`. Imprime el valor una vez (`--quiet` lo oculta). El rol por defecto es `viewer`; el de un agente necesita su sitio (`--site`) |
| `list` | Muestra variable, usuario, rol (y sitio, el de un agente) y si el valor está en el entorno o en el `.env`. Nunca muestra valores completos |
| `rotate NOMBRE` | Genera un valor nuevo en el `.env`. La configuración no cambia |
| `revoke NOMBRE --yes` | Quita la entrada de la configuración y la variable del `.env` |
| `verify NOMBRE [--url URL]` | Contra un Netwatch en marcha (por defecto `http://127.0.0.1:8080` o `NETWATCH_URL`): comprueba que el token se acepta y si puede escribir (o, si es de un agente, si ese Netwatch recoge datos de agentes), sin efectos secundarios |

Detalles:

- Edita el YAML línea a línea: conserva comentarios y formato. Si `auth.tokens`
  tiene un formato que no reconoce (por ejemplo, un mapa en línea con datos),
  no toca nada y pide editarlo a mano.
- Lee el `.env` como datos (nunca lo ejecuta) y conserva el resto de líneas.
- Rechaza nombres, usuarios o roles no válidos y no sobrescribe un token
  existente (para eso están `rotate` y `revoke`).
- `create`, `rotate` y `revoke` valen desde que Netwatch los lee: `pkill -HUP -x
  netwatch`, o un reinicio. Hasta entonces sigue valiendo lo anterior, y
  `verify` lo indica.

## Paso a paso (manual)

### 1. Generar un valor aleatorio

Cualquiera de estos comandos produce un token de 256 bits:

```bash
python3 -c "import secrets; print('nw_' + secrets.token_urlsafe(32))"
# o bien
echo "nw_$(openssl rand -base64 32 | tr -d '/+=\n')"
```

El prefijo `nw_` es opcional: solo ayuda a reconocerlo (por ejemplo, en
escáneres de secretos). No reutilices otros secretos: en particular,
`API_TOKEN` del `.env` es el token que los *synthetic checks* envían a servicios
externos, no un acceso a Netwatch.

### 2. Guardarlo como variable de entorno

Los secretos no se escriben en el YAML (regla del proyecto). Añádelo al `.env`
(ignorado por git) con un nombre por cliente o persona:

```bash
NETWATCH_ADMIN_TOKEN=nw_...
NETWATCH_GRAFANA_TOKEN=nw_...
```

Netwatch carga el `.env` al arrancar: lo busca en el directorio de trabajo y
en sus directorios superiores. Arrancando desde la raíz del repositorio no
hay que hacer nada más. Las variables que ya existen en el entorno del proceso
tienen prioridad sobre las del archivo. En systemd o Docker, donde no suele
haber `.env` en el directorio de trabajo, usa `EnvironmentFile=` o
`environment:` en Compose (ver abajo). Esas variables no cambian mientras
Netwatch está en marcha, así que rotar su valor exige reiniciar; para rotar con
`SIGHUP` en systemd, deja un `.env` en `WorkingDirectory=`
([ejemplo](OPERATIONS.md#changing-the-configuration-without-a-restart)).

### 3. Registrarlo en `auth.tokens`

En tu `config.yaml`, referencia la variable como **clave** del mapa. La
expansión `${VAR}` se hace sobre el texto del YAML antes de interpretarlo:

```yaml
auth:
  enabled: true
  tokens:
    "${NETWATCH_ADMIN_TOKEN}":
      username: "admin"
      role: "administrator"
      permissions: ["Read", "Write", "Configure", "Admin"]
    "${NETWATCH_GRAFANA_TOKEN}":
      username: "grafana"
      role: "viewer"
      permissions: ["Read"]
  public_paths:
    - "/health"
    - "/metrics"
  token_header: "Authorization"
```

Reglas (si no se cumplen, el servidor no arranca):

- `role` en minúsculas: `administrator`, `operator`, `viewer` o `agent` (solo para
  [multi-sitio](#roles)).
- `permissions` es obligatorio. Los de cada rol son los que escribe
  `scripts/api_token.py`; para `agent`, ninguno (`[]`). El control de
  acceso de la API se basa en `role`.
- Cada `${VAR}` sin valor por defecto debe existir en el entorno. Si falta,
  el arranque se detiene con
  `Required environment variable 'NETWATCH_ADMIN_TOKEN' not set` (fallo
  cerrado). **No uses `${VAR:-}`** para tokens ni dejes la variable vacía:
  registrarías un token vacío.
- `username` es el nombre que aparece como actor en los logs y en las
  transiciones de incidentes y silencios.
- `site_id` es solo para `agent`, y dice de qué sitio es (desde el 2026-12-31): el
  central no le acepta nada de otro. Sin él, el agente puede decir que es de
  cualquiera, y Netwatch avisa de ello al arrancar.

### 4. Hacer que Netwatch lo lea

```bash
pkill -HUP -x netwatch                           # si ya está en marcha
./target/release/netwatch --config config.yaml   # si no, desde la raíz del repo
```

El log lo confirma (`Configuration read again, in force: auth`). Si algo del
fichero no es válido, no cambia nada y el log dice por qué.

### 5. Comprobarlo

```bash
curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:8080/api/v1/devices
# 401: sin token
curl -s -o /dev/null -w '%{http_code}\n' \
  -H "Authorization: Bearer $NETWATCH_ADMIN_TOKEN" http://127.0.0.1:8080/api/v1/devices
# 200
```

## Usar el token

| Cliente | Cómo |
|---------|------|
| `curl` / scripts | `-H "Authorization: Bearer $TOKEN"` |
| Interfaz web | Campo **Token de API**, botón **Conectar** (ver [WEB.md](WEB.md)) |
| Alertmanager → webhook | El token de un `operator`. En Docker Compose, [así](#el-token-de-alertmanager); en otro sitio, `http_config.authorization.credentials_file` (tipo `Bearer` por defecto) en cada `webhook_configs` |
| Prometheus | No lo necesita: `/metrics` es pública por defecto. Si la quitas de `auth.public_paths`, `authorization.credentials_file` en su `scrape_configs`, con el token de un `viewer` (hasta el 2026-12-25 seguía abierta aunque se quitara) |

Con `token_header` personalizado (por ejemplo `X-Netwatch-Token`) el valor
**sigue llevando** el prefijo `Bearer `: `X-Netwatch-Token: Bearer <token>`.

### Docker Compose

`compose.yaml` solo pasa al contenedor las variables que enumera. Para cada
token, añade su variable a `compose.override.yaml` (sin tocar `compose.yaml`) y
monta tu configuración con `NETWATCH_CONFIG_FILE=./config.yaml` en `.env`.
Ejemplo completo en [Crear un token y usarlo en la web](#crear-un-token-y-usarlo-en-la-web):

```yaml
services:
  netwatch:
    environment:
      - NETWATCH_WEB_TOKEN=${NETWATCH_WEB_TOKEN:?falta NETWATCH_WEB_TOKEN en .env}
      - NETWATCH_ADMIN_TOKEN=${NETWATCH_ADMIN_TOKEN:?falta NETWATCH_ADMIN_TOKEN en .env}
```

#### El token de Alertmanager

Netwatch pide un token para recibir las alertas de Prometheus. El de Alertmanager no necesita
`compose.override.yaml`, porque `compose.yaml` ya se lo pasa a los dos (desde el 2026-12-31). Con tu
configuración montada (`NETWATCH_CONFIG_FILE=./config.yaml` en `.env`):

```bash
./scripts/api_token.py create alertmanager --role operator
docker compose --profile full up -d
docker compose logs alertmanager | grep NETWATCH_ALERTMANAGER_TOKEN   # dice algo si no lo tiene
```

`alertmanager/start.sh` lo deja en un archivo en memoria que solo lee Alertmanager, y se lo pone a cada
`webhook_configs`. No está en `alertmanager.yml` ni en las copias de seguridad. Como todo lo que se pasa por
`.env`, sí está en el entorno de los dos contenedores: quien puede usar Docker en ese equipo lo ve con
`docker inspect`, y Docker lo guarda con sus datos. Después de `rotate alertmanager`, repite la segunda orden.

La forma `${VAR:?mensaje}` hace que Compose falle si la variable no existe, en
lugar de pasar un valor vacío (Netwatch tampoco arrancaría: un token vacío se
rechaza).

## Roles

Comprobado en `src/api.rs` (2026-12-23):

| Operación | `viewer` | `operator` | `administrator` |
|-----------|:-------:|:----------:|:---------------:|
| Lecturas (`GET /api/v1/*`): inventario, checks, eventos, incidentes, topología, SNMP, SLO, Telegram status, alertas recibidas | ✅ (sin MAC) | ✅ | ✅ |
| Reconocer, resolver y cerrar incidentes; confirmar o rechazar la hipótesis de causa raíz (desde el 2026-12-23; el actor es el usuario del token) | ❌ 403 | ✅ | ✅ |
| Crear y cancelar silencios | ❌ 403 | ✅ | ✅ |
| Comprobar una entidad sin esperar a su turno (`POST /api/v1/checks/run`, desde el 2026-12-31) | ❌ 403 | ✅ | ✅ |
| Tráfico por host y servicio (`GET /api/v1/flows/*`, desde el 2026-12-23): quién habla con quién es un dato personal | ❌ 403 | ✅ | ✅ |
| Capturas de paquetes (`/api/v1/captures`, desde el 2026-12-23): iniciar, ver, detener, descargar y borrar | ❌ 403 | ❌ 403 | ✅ |
| Enviar mensajes o alertas a Telegram; webhook de Alertmanager, que puede reenviarlas (desde el 2026-12-28) | ❌ 403 | ✅ | ✅ |
| `monitor/ping`, `monitor/tcp`, `capacity/report`, vista previa de Telegram | ✅ | ✅ | ✅ |

- `viewer` no recibe direcciones MAC en el inventario, los vecinos ni la topología,
  tampoco dentro de un nombre o de una dirección IPv6
  ([API.md](API.md#mac-addresses) dice cuáles son las dos excepciones).
- Hay un cuarto rol, `agent` (desde el 2026-12-23), para los agentes de la
  monitorización multi-sitio: solo puede enviar al colector
  (`POST /api/v1/agents/register`, `/heartbeat` e `/ingest`, y
  `PUT /api/v1/agents/topology`) y solo en nombre del agente que indica su
  `username` y del sitio que indica su `site_id`. Cualquier otra petición,
  lecturas incluidas, recibe `403`, y los demás roles tampoco pueden enviar como
  agentes. Un token por agente:
  `./scripts/api_token.py create agent-madrid --role agent --site madrid` (ver
  `docs/OPERATIONS.md`, sección multi-sitio). De cada agente se guardan como
  mucho `collector.max_results_per_agent` resultados y
  `collector.max_events_per_agent` eventos: uno que envía de más pierde los suyos
  más antiguos, y no los de otro. Si se filtra uno, cámbialo: lo que se haya
  enviado con él lleva su `agent_id`.
- Las capturas de paquetes son la única operación exclusiva de `administrator`;
  en todo lo demás equivale a `operator`. Usa un token de `operator` para el día
  a día y reserva el de `administrator`.
- Las operaciones de la última fila solo exigen un token válido, sea cual sea
  el rol. Ten en cuenta que `ping`/`tcp` generan tráfico saliente (limitado por
  `ssrf.*`).

## Rotar y revocar

1. Genera un token nuevo, añádelo como otra entrada de `auth.tokens` (otra
   variable) y envía `SIGHUP`: `pkill -HUP -x netwatch`.
2. Cambia los clientes al token nuevo.
3. Elimina la entrada antigua y su variable, y envía `SIGHUP` otra vez. Desde
   ese momento el token antiguo recibe `401`.

Usa un token por cliente o persona para poder revocar uno sin afectar a los
demás.

## Problemas frecuentes

| Síntoma | Causa |
|---------|-------|
| `401` en todo `/api/v1/*` | `tokens: {}`, token mal copiado, falta `Bearer `, o cabecera distinta de `auth.token_header` |
| `403 Forbidden` | El rol no basta para la operación (ver tabla) |
| No arranca: `Required environment variable '…' not set` | La variable no está ni en el entorno ni en el `.env` que encuentra Netwatch (el del directorio de trabajo o uno superior). `./scripts/api_token.py list` lo marca como `FALTA` |
| No arranca: `auth.tokens contains an empty token` | Un `"${VAR}"` de `auth.tokens` tiene la variable definida pero vacía (por ejemplo `NETWATCH_WEB_TOKEN=` en `.env`, o Compose pasando `${X:-}`). Un token vacío nunca autentica; dale valor (`./scripts/api_token.py rotate NOMBRE`) o quita la entrada |
| No arranca: `auth.tokens.…: missing field` o `expected one of` | Falta `permissions` o `role` no está en minúsculas. El mensaje dice la línea, y no el token |
| El token cambió en `.env` pero sigue valiendo el viejo | Netwatch no lo ha leído: `pkill -HUP -x netwatch`. Si después lo sigue rechazando, mira en el log si la configuración tiene un error, y si en el entorno con el que arrancó hay una variable con el mismo nombre: tiene prioridad sobre el `.env` |
| No arranca por una variable que solo aparece en un comentario | `${VAR}` se expande en todo el texto del YAML, **comentarios incluidos**: borra el comentario o usa `${VAR:-}` en él |

## Seguridad

- Fuera de localhost usa HTTPS, o el token viaja en claro. Desde el 2026-12-23
  Netwatch sirve HTTPS por sí mismo (`tls.enabled`, con mTLS opcional; ver
  `docs/CONFIGURATION.md`, sección TLS). Tras un proxy HTTPS, declara la dirección
  del proxy (y ninguna que pueda tener un cliente) en `rate_limit.trusted_proxies`,
  para que el límite de peticiones se aplique por cliente y no al proxy entero.
- mTLS (`tls.require_client_auth`) solo autentica la conexión: el token sigue
  haciendo falta y es el que da el rol.
- El límite de peticiones (`rate_limit`) cuenta por dirección del cliente (el
  extremo TCP). `X-Forwarded-For` solo se cree si llega de un proxy de
  `trusted_proxies`. Las peticiones sin un token válido llevan su propia cuenta,
  con el mismo límite; en IPv6, una por cada red /64.
- Los tokens se guardan en memoria tal cual (sin hash). Protege el entorno del
  proceso y los archivos `.env`/`config.yaml` (`chmod 600`). Los backups de
  `scripts/backup.sh` no los incluyen.
- La interfaz web solo guarda el token en memoria, o en `sessionStorage` si marcas
  **Recordar en esta pestaña**.
