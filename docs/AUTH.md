# Tokens de API

Netwatch protege `/api/v1/*` (y por tanto la interfaz web) con tokens
**Bearer**. La autenticación está activada por defecto y, mientras no definas
ningún token, todas esas rutas responden `401`.

> **Netwatch no tiene ningún endpoint que emita tokens.** Un token es un
> secreto aleatorio que se guarda en el `.env` y se registra en `auth.tokens`
> de la configuración. Netwatch solo lo compara con la cabecera de cada
> petición. Los tokens se leen al arrancar: cualquier alta, baja o cambio
> requiere reiniciar el servidor (no hay hot-reload).

Para probar la interfaz en local no necesitas nada de esto:
`./scripts/web_demo.sh` genera un token temporal (o usa `NETWATCH_WEB_TOKEN`
del `.env`) y lo imprime. Ver [WEB.md](WEB.md).

## Forma rápida: `scripts/api_token.py`

El script hace los pasos manuales de la sección siguiente. Solo necesita
Python 3 (biblioteca estándar) y trabaja por defecto con `config.yaml` y `.env`
de la raíz del repositorio (`--config` y `--env-file` para otros):

```bash
./scripts/api_token.py create admin --role administrator   # genera, guarda en .env y registra
./target/release/netwatch --config config.yaml              # (re)inicia desde la raíz
./scripts/api_token.py verify admin                         # ¿lo acepta? ¿qué rol tiene?
```

| Subcomando | Qué hace |
|------------|----------|
| `create NOMBRE [--role viewer\|operator\|administrator] [--username U] [--quiet]` | Genera `nw_` + 256 bits aleatorios, lo añade al `.env` como `NETWATCH_<NOMBRE>_TOKEN` (permisos `600`) y añade la entrada `"${NETWATCH_<NOMBRE>_TOKEN}"` a `auth.tokens`. Si no existe `config.yaml`, lo crea a partir de `config.example.yaml`. Imprime el valor una vez (`--quiet` lo oculta). El rol por defecto es `viewer` |
| `list` | Muestra variable, usuario, rol y si el valor está en el entorno o en el `.env`. Nunca muestra valores completos |
| `rotate NOMBRE` | Genera un valor nuevo en el `.env`. La configuración no cambia |
| `revoke NOMBRE --yes` | Quita la entrada de la configuración y la variable del `.env` |
| `verify NOMBRE [--url URL]` | Contra un Netwatch en marcha (por defecto `http://127.0.0.1:8080` o `NETWATCH_URL`): comprueba que el token se acepta y si puede escribir, sin efectos secundarios |

Detalles:

- Edita el YAML línea a línea: conserva comentarios y formato. Si `auth.tokens`
  tiene un formato que no reconoce (por ejemplo, un mapa en línea con datos),
  no toca nada y pide editarlo a mano.
- Lee el `.env` como datos (nunca lo ejecuta) y conserva el resto de líneas.
- Rechaza nombres, usuarios o roles no válidos y no sobrescribe un token
  existente (para eso están `rotate` y `revoke`).
- Después de `create`, `rotate` o `revoke` hay que reiniciar Netwatch. Hasta
  entonces sigue valiendo lo anterior, y `verify` lo indica.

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
`environment:` en Compose (ver abajo).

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

- `role` en minúsculas: `administrator`, `operator` o `viewer`.
- `permissions` es obligatorio. Usa los de la tabla de roles. El control de
  acceso de la API se basa en `role`.
- Cada `${VAR}` sin valor por defecto debe existir en el entorno. Si falta,
  el arranque se detiene con
  `Required environment variable 'NETWATCH_ADMIN_TOKEN' not set` (fallo
  cerrado). **No uses `${VAR:-}`** para tokens ni dejes la variable vacía:
  registrarías un token vacío.
- `username` es el nombre que aparece como actor en los logs y en las
  transiciones de incidentes y silencios.

### 4. Reiniciar Netwatch

```bash
./target/release/netwatch --config config.yaml   # desde la raíz del repo
```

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
| Alertmanager → webhook | `http_config.authorization.credentials_file` con el token (tipo `Bearer` por defecto) en cada `webhook_configs` |
| Prometheus | No lo necesita: `/metrics` es pública por defecto |

Con `token_header` personalizado (por ejemplo `X-Netwatch-Token`) el valor
**sigue llevando** el prefijo `Bearer `: `X-Netwatch-Token: Bearer <token>`.

### Docker Compose

`compose.yaml` solo pasa al contenedor las variables que enumera. Añade las tuyas
en `services.netwatch.environment` y monta tu configuración con
`NETWATCH_CONFIG_FILE=./config.yaml`:

```yaml
    environment:
      - NETWATCH_ADMIN_TOKEN=${NETWATCH_ADMIN_TOKEN:?define NETWATCH_ADMIN_TOKEN en .env}
```

La forma `${VAR:?mensaje}` hace que Compose falle si la variable no existe, en
lugar de pasar un valor vacío.

## Roles

Comprobado en `src/api.rs` (2026-12-22):

| Operación | `viewer` | `operator` | `administrator` |
|-----------|:-------:|:----------:|:---------------:|
| Lecturas (`GET /api/v1/*`): inventario, checks, eventos, incidentes, topología, SNMP, SLO, Telegram status, alertas recibidas | ✅ (sin MAC) | ✅ | ✅ |
| Reconocer, resolver y cerrar incidentes | ❌ 403 | ✅ | ✅ |
| Crear y cancelar silencios | ❌ 403 | ✅ | ✅ |
| Enviar mensajes o alertas a Telegram | ❌ 403 | ✅ | ✅ |
| `monitor/ping`, `monitor/tcp`, `capacity/report`, confirmar hipótesis, webhook de Alertmanager, vista previa de Telegram | ✅ | ✅ | ✅ |

- `viewer` no recibe direcciones MAC en las respuestas de inventario.
- Hoy no hay ninguna operación exclusiva de `administrator`: en la API equivale
  a `operator`.
- Las operaciones de la última fila solo exigen un token válido, sea cual sea
  el rol. Ten en cuenta que `ping`/`tcp` generan tráfico saliente (limitado por
  `ssrf.*`).

## Rotar y revocar

1. Genera un token nuevo, añádelo como otra entrada de `auth.tokens` (otra
   variable) y reinicia.
2. Cambia los clientes al token nuevo.
3. Elimina la entrada antigua y su variable, y reinicia. Desde ese momento el
   token antiguo recibe `401`.

Usa un token por cliente o persona para poder revocar uno sin afectar a los
demás.

## Problemas frecuentes

| Síntoma | Causa |
|---------|-------|
| `401` en todo `/api/v1/*` | `tokens: {}`, token mal copiado, falta `Bearer `, o cabecera distinta de `auth.token_header` |
| `403 Forbidden` | El rol no basta para la operación (ver tabla) |
| No arranca: `Required environment variable '…' not set` | La variable no está ni en el entorno ni en el `.env` que encuentra Netwatch (el del directorio de trabajo o uno superior). `./scripts/api_token.py list` lo marca como `FALTA` |
| No arranca: `auth.tokens contains an empty token` | Un `"${VAR}"` de `auth.tokens` tiene la variable definida pero vacía (por ejemplo `NETWATCH_WEB_TOKEN=` en `.env`, o Compose pasando `${X:-}`). Un token vacío nunca autentica; dale valor (`./scripts/api_token.py rotate NOMBRE`) o quita la entrada |
| No arranca al leer `auth` | Falta `permissions` o `role` no está en minúsculas |
| El token cambió en `.env` pero sigue valiendo el viejo | Hay que reiniciar Netwatch. Si lo sigue rechazando, una variable del entorno del shell con el mismo nombre tiene prioridad sobre el `.env` |
| No arranca por una variable que solo aparece en un comentario | `${VAR}` se expande en todo el texto del YAML, **comentarios incluidos**: borra el comentario o usa `${VAR:-}` en él |

## Seguridad

- Netwatch no ofrece TLS propio: fuera de localhost, publícalo tras un proxy
  HTTPS. Si no, el token viaja en claro.
- Los tokens se guardan en memoria tal cual (sin hash). Protege el entorno del
  proceso y los archivos `.env`/`config.yaml` (`chmod 600`). Los backups de
  `scripts/backup.sh` no los incluyen.
- La interfaz web solo guarda el token en memoria, o en `sessionStorage` si marcas
  **Recordar en esta pestaña**.
