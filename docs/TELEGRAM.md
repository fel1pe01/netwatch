# Telegram Bot — Funcionalidades

> **Estado**: Documentación generada **exclusivamente** desde código: `src/telegram_config.rs`, `src/notifications.rs`, `src/incidents.rs`, `config.example.yaml`. **NO hay comandos de bot implementados** — el bot es **solo emisor de notificaciones** (one-way). Marcas: ✅ = existe en código, ❌ = no verificado en runtime.

---

## Qué ES y qué NO ES

| Característica | Estado |
|----------------|--------|
| Envía notificaciones a chat/grupo/canal | ✅ Implementado |
| Recibe comandos de usuarios (`/start`, `/help`, etc.) | ❌ **NO IMPLEMENTADO** |
| Webhook / long-polling para mensajes entrantes | ❌ **NO IMPLEMENTADO** |
| Bot interactivo (menús, botones, callbacks) | ❌ **NO IMPLEMENTADO** |
| Responde a mensajes | ❌ **NO IMPLEMENTADO** |

> **Aclaración explícita**: El bot **NO acepta comandos del usuario**. Es un **emisor unidireccional** (fire-and-forget) para alertas e incidentes. No hay handler de updates, no hay `getUpdates` ni webhook de entrada.

---

## Eventos que disparan notificaciones

Desde `src/incidents.rs` (`IncidentEngine::process_event` + `notification_manager`):

| Evento | Método `NotificationManager` | Cuándo se dispara |
|--------|------------------------------|-------------------|
| Incidente **abierto** (nuevo) | `notify_incident_opened` | `EventType::CheckFailed`, `ThresholdBreached`, `AnomalyDetected` crean incidente nuevo |
| Incidente **resuelto** (auto) | `notify_incident_resolved` | `EventType::CheckCompleted`, `ThresholdRecovered` resuelven incidente abierto/acknowledged |
| Incidente **reconocido** (ack) | `notify_incident_acknowledged` | ⚠️ **Método existe** pero **no se llama** desde `IncidentEngine` actual |
| Incidente **cerrado** | `notify_incident_closed` | ⚠️ **Método existe** pero **no se llama** desde `IncidentEngine` actual |

> **Discrepancia detectada**: `NotificationManager` tiene 4 métodos (`opened`, `acknowledged`, `resolved`, `closed`) pero `IncidentEngine` solo llama a `opened` (línea 689-694) y `resolved` (línea 714-719). No hay llamadas para `acknowledged` ni `closed` en el código actual.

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
- `protocol`: Extraído de `evidence[0].protocol` o `"unknown"`
- `timestamp`: `incident.created_at`
- `description`: `incident.description` o `"N/A"`

---

### 2. Incidente RECONOCIDO (`format_incident_acknowledged`) — **NO SE USA**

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

### 4. Incidente CERRADO (`format_incident_closed`) — **NO SE USA**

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
| `enabled: true`, token seteado, **red caída** | Reintentos con backoff exponencial (5s, 10s, 20s...); tras `max_retries+1` fallos: log `error` y devuelve `Err` |
| `enabled: true`, token seteado, **API Telegram 4xx** | No reintenta (error cliente); log `error` inmediato |
| `enabled: true`, token seteado, **API Telegram 5xx** | Reintenta con backoff |
| Rate limit interno (20 msg/s) | `TokenBucket` en `TelegramNotifier` (ver `notifications.rs:45-80`) |

> **No hay pánico** (`panic!`) en ningún camino. Todo retorna `Result` y se loggea con `tracing::error!`/`warn!`/`info!`.

---

## Rate limiting y reintentos

- **Rate limiter**: Token bucket 20 tokens/seg (hardcoded en `notifications.rs:91`). Conservador vs límite real de Telegram (~30/s).
- **Reintentos**: `max_retries` (default 3) → total intentos = 4.
- **Backoff**: Exponencial `retry_backoff_seconds * 2^attempt` (default 5s → 5s, 10s, 20s, 40s).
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

> No hay más variables de entorno para Telegram. La configuración de comportamiento (parse_mode, timeouts, retries) es solo vía YAML.

---

## Tests existentes (unitarios)

| Archivo | Tests | Qué cubren |
|---------|-------|------------|
| `src/telegram_config.rs` | 6 tests | `from_env()` con/sin vars, vacíos, `disabled()`, `for_testing()`, `api_url()` |
| `src/notifications.rs` | 4 tests | Rate limiter, serialización `TelegramMessage`, `from_central_config`, `TelegramNotifierConfig::default()` |

**No hay tests de integración** que verifiquen envío real a Telegram API (requeriría token real y red). Los tests usan `for_testing()` con valores dummy (`"test_bot_token"`, `"test_chat_id"`).

---

## Resumen de discrepancias / limitaciones conocidas

1. **Solo 2 de 4 tipos de notificación se usan**: `opened` y `resolved` son llamados desde `IncidentEngine`; `acknowledged` y `closed` tienen métodos en `NotificationManager` pero **no se invocan** en ningún lado.

2. **No hay notificaciones para alertas directas** (`AlertEngine` emite `ThresholdBreached`/`ThresholdRecovered` que `IncidentEngine` consume y convierte en incidentes — así que indirectamente sí notifican, pero no hay camino directo `AlertEngine → NotificationManager`).

3. **No hay comandos de bot** — es emisor unidireccional puro.

4. **No hay hot-reload** de credenciales — requiere reinicio.

5. **Rate limiter hardcoded a 20 msg/s** — no configurable via YAML.

6. **`disable_notification: null`** — no se usa el parámetro `disable_notification` de Telegram API (silent messages).

7. **`chat_id` único** — no soporta múltiples chats/destinatarios; `NotificationManager` tiene un solo `TelegramNotifier`.

---

## Verificaciones

| Test | Estado |
|------|--------|
| `cargo test telegram_config` | ❌ no verificado |
| `cargo test notifications` | ❌ no verificado |
| Envío real a Telegram (manual) | ❌ no verificado |