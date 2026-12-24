# Telegram Bot — Funcionalidades

> **Estado**: documentación contrastada con el código: `src/telegram_config.rs`, `src/notifications.rs`, `src/telegram_bot.rs`, `src/alertmanager.rs`, `src/api.rs`, `config.example.yaml`.

---

## Qué ES y qué NO ES

| Característica | Estado |
|----------------|--------|
| Notificaciones automáticas de incidentes (abierto/resuelto) | ✅ Implementado |
| Envío de **mensajes personalizados** al chat/canal desde la interfaz web o la API | ✅ Implementado (`POST /api/v1/telegram/messages`) |
| Envío de **alertas con formato Alertmanager** (compuestas o recibidas) | ✅ Implementado (`POST /api/v1/telegram/alertmanager`) |
| Reenvío automático del webhook de Alertmanager a Telegram | ✅ Opcional (`telegram.forward_alertmanager`) |
| Comandos de usuario (`/status`, `/hosts`, `/incidents`…) por long-polling | ✅ Implementado en `src/telegram_bot.rs` (`telegram_bot.commands_enabled`, lista blanca `TELEGRAM_ALLOWED_USER_IDS`) |
| Webhook de entrada de Telegram, menús, botones, callbacks | ❌ No implementado |
| Varios chats de destino | ❌ No: un único `TELEGRAM_CHAT_ID` |

---

## Envío desde la interfaz web y la API

La categoría **Telegram** de la interfaz web (ver [WEB.md](WEB.md)) usa estos
endpoints (detalle en [API.md](API.md)):

| Endpoint | Rol | Uso |
|----------|-----|-----|
| `GET /api/v1/telegram/status` | cualquiera autenticado | ¿Se puede enviar? Chat enmascarado (`••••7890`), `parse_mode`, reenvío. Nunca devuelve token ni chat completo |
| `POST /api/v1/telegram/messages` | operador | Mensaje libre: `{"text": "...", "format": "text"\|"html", "disable_notification": false}` |
| `POST /api/v1/telegram/alertmanager` | operador | Payload de Alertmanager → mensaje formateado y enviado |
| `POST /api/v1/telegram/alertmanager?dry_run=true` | cualquiera autenticado | Solo devuelve el texto (vista previa); funciona sin Telegram configurado |
| `GET /api/v1/alerts/received` | cualquiera autenticado | Últimas 50 notificaciones del webhook (memoria; se pierden al reiniciar) |

Requisitos para enviar: `telegram.enabled: true` y `TELEGRAM_BOT_TOKEN` +
`TELEGRAM_CHAT_ID` en el entorno. Si falta algo, el envío responde `503` y la
interfaz deshabilita los botones. Para un canal, el bot debe ser
administrador con permiso para publicar.

Comportamiento:

- `format: "text"` (por defecto) escapa `<`, `>`, `&` y `"`: el texto llega tal
  cual. `format: "html"` envía el subconjunto HTML de Telegram sin modificar;
  si Telegram lo rechaza (etiquetas no válidas) la API responde `400` con la
  descripción de Telegram.
- Máximo 4096 caracteres (límite de Telegram) tras recortar espacios.
- **Un solo intento**, sin reintentos ni backoff (a diferencia de las
  notificaciones de incidentes): el resultado se muestra al momento. Errores:
  `400` rechazo de Telegram, `502` error del servidor de Telegram/red. Los
  errores no incluyen el token.
- Se registra en log el actor y el número de caracteres, no el contenido.

### Formato de alertas de Alertmanager

El mismo formateador (`src/alertmanager.rs`) se usa para la vista previa, el
envío manual y el reenvío del webhook:

```html
🔥 <b>[FIRING:1] NetwatchDown</b>
<b>Severity:</b> critical
<b>Receiver:</b> critical-alerts

• <b>Netwatch is down</b>
<i>instance: <code>netwatch:8080</code> · since: 2026-12-01 10:00 UTC</i>
```

Icono según severidad (`🔥` critical, `⚠️` warning, `🔔` resto) y `✅ [RESOLVED]`
para grupos resueltos. Todos los valores se escapan y se recortan a 300
caracteres; se listan como máximo 10 alertas (`… and N more alert(s)`) y el
mensaje nunca supera 4096 caracteres. Se aceptan hasta 200 alertas por payload.

### Reenvío automático del webhook

```yaml
telegram:
  enabled: true
  forward_alertmanager: true   # por defecto false
```

Con el reenvío activo, cada `POST /api/v1/alerts/webhook` se formatea y se envía.
Si Telegram falla, el webhook responde `502` para que Alertmanager reintente
(la notificación queda registrada como no reenviada). Si usas el reenvío,
**no** configures además `telegram_configs` en `alertmanager.yml`, o recibirás
cada alerta dos veces.

Con `auth.enabled: true` el webhook requiere token: configura en Alertmanager
`http_config.authorization.credentials` (o `credentials_file`) con un token de
Netwatch.

---

## Eventos que disparan notificaciones

Desde `src/incidents.rs` (`IncidentEngine::process_event` + `notification_manager`):

| Evento | Método `NotificationManager` | Cuándo se dispara |
|--------|------------------------------|-------------------|
| Incidente **abierto** (nuevo) | `notify_incident_opened` | `EventType::CheckFailed`, `ThresholdBreached`, `AnomalyDetected` crean incidente nuevo |
| Incidente que **empeora** | `notify_incident_worse` | La gravedad de un incidente activo sube (por ejemplo, un SLO que pasa de `slow_burn` a `fast_burn`), aunque esté en su cooldown. Con un silencio, o con una caída que lo explique, espera a que terminen |
| Incidente **resuelto** (auto) | `notify_incident_resolved` | `EventType::CheckCompleted`, `ThresholdRecovered` resuelven incidente abierto/acknowledged |
| Incidente **reconocido**, **resuelto** o **cerrado** a mano | `notify_incident_acknowledged` / `_resolved` / `_closed` | `POST /api/v1/incidents/:id/acknowledge\|resolve\|close` (`src/api.rs`), con el actor del token y el motivo |

Los `notify_*` solo dan formato al mensaje y lo encolan; un worker lo entrega (ver
"Rate limiting y reintentos"). Así una API de Telegram lenta o caída nunca bloquea el
motor de incidentes ni la respuesta de la API.

---

## Formato de mensajes (HTML)

Todos los mensajes usan `parse_mode: "HTML"` (configurable en `telegram.parse_mode`, default `"HTML"`).

### 1. Incidente ABIERTO (`format_incident_opened`)

```html
<b>🚨 INCIDENT OPENED</b>
<b>ID:</b> <code>inc-uuid-v4</code>
<b>Title:</b> Check failed: dev-abc123
<b>Severity:</b> critical
<b>Entity:</b> dev-abc123 (Device)
<b>Protocol:</b> icmp
<b>Time:</b> 2026-12-01 12:00:00 UTC
<b>Description:</b> Check failed
```

**Campos** (desde `IncidentNotification` en `notifications.rs:270-286`):
- `id`: UUID v4 del incidente
- `title`: Generado en `IncidentEngine` según `EventType`
- `severity`: `info` / `warning` / `critical` (desde `IncidentSeverity`)
- `entity_id` + `entity_type`: Entidad afectada
- `protocol`: el del check o la anomalía que lo abrió; si no lo hay, el mensaje no tiene esa línea
- `timestamp`: cuándo pasó lo que cuenta el mensaje (`incident.updated_at`); hasta el 2026-12-24
  todos llevaban la hora de apertura
- `description`: `incident.description` o `"N/A"`

Si empeora (`format_incident_worse`), el mensaje es el mismo con el título
`⬆️ INCIDENT GOT WORSE` y la gravedad y la descripción nuevas.

---

### 2. Incidente RECONOCIDO (`format_incident_acknowledged`)

```html
<b>✋ INCIDENT ACKNOWLEDGED</b>
<b>ID:</b> <code>inc-uuid</code>
<b>Title:</b> ...
<b>Acknowledged by:</b> operador1
<b>Reason:</b> Investigando
<b>Time:</b> 2026-12-01 12:05:00 UTC
```

**Campos**: `acknowledged_by`, `acknowledged_reason` (desde transiciones del incidente).

---

### 3. Incidente RESUELTO (`format_incident_resolved`)

```html
<b>✅ INCIDENT RESOLVED</b>
<b>ID:</b> <code>inc-uuid</code>
<b>Title:</b> Check failed: dev-abc123
<b>Resolved by:</b> auto
<b>Reason:</b> Condition recovered
<b>Time:</b> 2026-12-01 12:10:00 UTC
```

**Campos**: `resolved_by` (default `"auto"`), `resolved_reason` (default `"Condition recovered"`).

---

### 4. Incidente CERRADO (`format_incident_closed`)

```html
<b>🔒 INCIDENT CLOSED</b>
<b>ID:</b> <code>inc-uuid</code>
<b>Title:</b> ...
<b>Closed by:</b> admin
<b>Reason:</b> Confirmado falso positivo
<b>Time:</b> 2026-12-01 12:15:00 UTC
```

---

## Configuración YAML (`telegram:` section)

```yaml
telegram:
  enabled: false              # Master switch (default: false)
  parse_mode: "HTML"          # "HTML" | "Markdown" | "MarkdownV2" (default: "HTML")
  timeout_seconds: 10         # HTTP timeout reqwest (default: 10)
  max_retries: 3              # Reintentos totales = max_retries + 1 (default: 3)
  retry_backoff_seconds: 5    # Base backoff exponencial: 5s, 10s, 20s... (default: 5)
```

**Credenciales**: **Nunca en YAML**. Se leen de variables de entorno:
- `TELEGRAM_BOT_TOKEN` (formato `123456789:ABCdefGhIjkLmNoPqRsTuVwXyZ`)
- `TELEGRAM_CHAT_ID` (formato `-100xxxxxxxxxx` para grupos/canales)

Ver `src/config.rs:82-121` (`TelegramNotifierConfig`), `src/telegram_config.rs:14-30`.

---

## Inicialización y comportamiento sin credenciales

### Flujo de arranque (`src/main.rs:370-381`)

```rust
// 1. Inicializa config centralizada desde env vars
let _ = telegram_config::init_telegram_config();

// 2. Si config.telegram.enabled == true Y credenciales válidas:
if config.telegram.enabled {
    notification_manager.init_telegram(
        telegram_config::get_telegram_config().clone(),
        config.telegram.clone(),
    );
}
```

### `TelegramConfig::from_env()` (`telegram_config.rs:16-30`)

```rust
pub fn from_env() -> Option<Self> {
    let bot_token = std::env::var("TELEGRAM_BOT_TOKEN").ok()?;
    let chat_id = std::env::var("TELEGRAM_CHAT_ID").ok()?;
    if bot_token.is_empty() || chat_id.is_empty() {
        return None;  // Trata vacíos como no configurado
    }
    Some(Self { bot_token, chat_id, enabled: true })
}
```

### Comportamiento sin token / sin red

| Situación | Comportamiento |
|-----------|----------------|
| `telegram.enabled: false` | No se inicializa notifier; `Ok(())` silencioso |
| `enabled: true` pero `TELEGRAM_BOT_TOKEN` no seteado | `from_env()` → `None` → notifier no creado; logs **no** errores |
| `enabled: true`, token seteado, **red caída** | Reintentos con backoff exponencial (5s, 10s, 20s...); tras `max_retries+1` intentos: log `error`, `netwatch_notifications_total{outcome="failed"}` |
| `enabled: true`, token seteado, **API Telegram 429** | Espera el `retry_after` que pide Telegram (cuerpo o cabecera `Retry-After`) y reintenta |
| `enabled: true`, token seteado, **API Telegram 4xx** (no 429) | No reintenta (error cliente); log `error` inmediato |
| `enabled: true`, token seteado, **API Telegram 5xx** | Reintenta con backoff |
| Cola llena (256 mensajes pendientes) | El mensaje nuevo se descarta y se cuenta (`outcome="dropped"`); nunca bloquea |
| Rate limit interno (20 msg/s) | `TokenBucket` en `TelegramNotifier` (ver `notifications.rs:45-80`) |

> **No hay pánico** (`panic!`) en ningún camino. Todo retorna `Result` y se loggea con `tracing::error!`/`warn!`/`info!`.

---

## Rate limiting y reintentos

- **Rate limiter**: Token bucket 20 tokens/seg (hardcoded en `notifications.rs:91`). Conservador vs límite real de Telegram (~30/s).
- **Cola**: las notificaciones de incidentes pasan por una cola de 256 mensajes; un worker
  las entrega de una en una y en orden. Si está llena, el mensaje se descarta y se cuenta.
- **Reintentos**: `max_retries` (default 3) → total intentos = 4. Tras un 429 se espera el
  `retry_after` indicado; tras un 5xx o un error de red, backoff exponencial
  `retry_backoff_seconds * 2^n` (default 5s → 5s, 10s, 20s). Ninguna espera pasa de 5 minutos.
  Los demás 4xx no se reintentan.
- **Métricas**: `netwatch_notifications_total{channel, outcome}` (`sent`, `failed`, `dropped`) y
  `netwatch_notification_retries_total{channel}`; la regla `NetwatchNotificationsFailing` avisa
  de fallos y descartes.
- **Timeout HTTP**: `timeout_seconds` (default 10s) en `reqwest::Client`.

---

## Creación del bot y obtención de Chat ID

### 1. Crear bot con @BotFather

```text
Usuario: /newbot
BotFather: Alright, a new bot. How are we going to call it?
Usuario: Mi Netwatch Bot
BotFather: Good. Now choose a username...
Usuario: mi_netwatch_bot
BotFather: Done! Congratulations on your new bot.
         Use this token to access the HTTP API:
         <TELEGRAM_BOT_TOKEN>
```

### 2. Obtener Chat ID

**Opción A: Grupo/Canal (recomendado para alertas)**
1. Añade el bot al grupo/canal como **administrador** (necesario para leer mensajes en grupos).
2. Envía un mensaje en el grupo.
3. Usa `https://api.telegram.org/bot<TELEGRAM_BOT_TOKEN>/getUpdates` o script:
   ```bash
   curl "https://api.telegram.org/bot<TOKEN>/getUpdates" | jq '.result[].message.chat.id'
   ```
   Resultado típico: `-1001234567890` (formato `-100` + ID numérico).

**Opción B: Chat privado**
1. Inicia chat con el bot (`/start`).
2. `getUpdates` → `chat.id` positivo (ej. `123456789`).

### 3. Configurar en `.env`

```bash
TELEGRAM_BOT_TOKEN=123456789:ABCdefGhIjkLmNoPqRsTuVwXyZ
TELEGRAM_CHAT_ID=-1001234567890
```

### 4. Habilitar en config

```yaml
telegram:
  enabled: true
  # parse_mode, timeout, retries, backoff — opcionales, usan defaults
```

---

## Variables de entorno relacionadas

| Variable | Descripción | Ejemplo |
|----------|-------------|---------|
| `TELEGRAM_BOT_TOKEN` | Token del bot (obligatorio si enabled) | `123456789:ABC...` |
| `TELEGRAM_CHAT_ID` | Chat destino (obligatorio si enabled) | `-1001234567890` |
| `TELEGRAM_API_BASE_URL` | Opcional: sustituye a `telegram.api_base_url` (servidor propio de la Bot API o un mock); vacía = la del YAML | `http://telegram-bot-api:8081` |

> El resto de la configuración de comportamiento (parse_mode, timeouts, retries) es solo vía YAML. `telegram.api_base_url` (por defecto `https://api.telegram.org`, desde el 2026-12-23) vale para las notificaciones y para el bot de comandos.

---

## Tests existentes

| Archivo | Tests | Qué cubren |
|---------|-------|------------|
| `src/telegram_config.rs` | 6 tests | `from_env()` con/sin vars, vacíos, `disabled()`, `for_testing()`, `api_url()` |
| `src/notifications.rs` | 5 tests | Rate limiter, serialización `TelegramMessage`, `from_central_config`, `TelegramNotifierConfig::default()`, chat enmascarado |
| `src/alertmanager.rs` | 8 tests | Payload real (camelCase) y legado, escape, resueltas, límite de 4096 caracteres, truncado UTF-8, buffer acotado |
| `tests/telegram_api_tests.rs` | 14 tests | Endpoints `/api/v1/telegram/*` y webhook contra un **mock local** de la Bot API: roles, validación, escape, errores 400/502 sin token, vista previa, reenvío |
| `tests/notification_delivery_tests.rs` | 6 tests | Contra un mock de la Bot API: 429 con `retry_after`, 5xx reintentado y 400 no, un Telegram lento no bloquea el motor de incidentes (aperturas, con escape HTML), ack/resolve/close desde la API se notifican en orden, y `telegram.api_base_url` (validación y uso) |
| `scripts/compose_smoke.sh` | — | En el stack de Compose: Alertmanager → `/api/v1/alerts/webhook` → reenvío a Telegram a través de `telegram.api_base_url`, contra un mock de la Bot API (`scripts/compose_smoke/telegram_mock.sh`, token falso) |
| `tests/telegram_bot_tests.rs` | 25 tests | Comandos del bot (autorización, límites, escape, truncado) y el bucle de long polling contra un **mock local** de la Bot API: la parada es inmediata, también durante la espera tras un sondeo fallido |
| `tests/web_ui.test.cjs` | 5 tests de Telegram | Página Telegram de la interfaz (Playwright, API simulada) |

No hay tests contra la API real de Telegram (requeriría token y red): el envío real sigue sin verificar. Hasta el 2026-12-23 sí los había sin querer: `TelegramBot::with_base_url` ignoraba la URL, y los tests que arrancan el bucle del bot llamaban a api.telegram.org con un token falso.

---

## Resumen de discrepancias / limitaciones conocidas

1. **No hay notificaciones para alertas directas** (`AlertEngine` emite `ThresholdBreached`/`ThresholdRecovered` que `IncidentEngine` consume y convierte en incidentes — así que indirectamente sí notifican, pero no hay camino directo `AlertEngine → NotificationManager`).

2. **Comandos de bot** — existen (`src/telegram_bot.rs`), pero solo por long-polling y para usuarios de la lista blanca.

3. **Las credenciales se leen al arrancar** — cambiarlas requiere un reinicio; `SIGHUP` no las recarga.

4. **Rate limiter hardcoded a 20 msg/s** — no configurable via YAML.

5. **Mensajes silenciosos** — solo los mensajes personalizados admiten `disable_notification`; las notificaciones de incidentes y alertas suenan siempre.

6. **`chat_id` único** — no soporta múltiples chats/destinatarios; `NotificationManager` tiene un solo `TelegramNotifier`.

---

## Verificaciones

| Test | Estado |
|------|--------|
| `cargo test --test telegram_api_tests` | ✅ 14 passed (2026-12-22) |
| `cargo test --lib -- alertmanager notifications` | ✅ 2026-12-22 |
| Envío real a Telegram (manual) | ❌ no verificado |