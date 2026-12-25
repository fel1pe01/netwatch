# Telegram

Netwatch usa un bot de Telegram para dos cosas, que se activan por separado:

- **Avisar** en un chat de lo que pasa: `telegram.enabled`.
- **Contestar** en ese chat a quien pregunta, con botones, y dejarle actuar si se permite:
  `telegram_bot.commands_enabled` y `telegram_bot.actions_enabled`.

Todo es en español. Los títulos de las incidencias, los errores y las líneas del historial llegan
como los escribe Netwatch, en inglés: son los mismos que en la API y en la web.

## Ponerlo en marcha

1. **Crea el bot.** En Telegram, escribe `/newbot` a [@BotFather](https://t.me/BotFather) y guarda
   el token que te da.
2. **Elige el chat.** Puede ser tu conversación con el bot (escríbele `/start`) o un grupo (añádelo
   y escribe algo).
3. **Averigua los números** del chat y de tu usuario, con Netwatch parado:

   ```bash
   read -rs TOKEN   # pega el token: no se ve ni queda en el historial
   curl -s "https://api.telegram.org/bot$TOKEN/getUpdates" |
     jq '.result[].message | {chat: .chat.id, usuario: .from.id}'
   ```

   El de un grupo es negativo (`-1001234567890`), y el de un chat privado es el mismo que el del
   usuario.
4. **Ponlos en `.env`**, nunca en el YAML:

   ```bash
   TELEGRAM_BOT_TOKEN=123456789:ABCdefGhIjkLmNoPqRsTuVwXyZ
   TELEGRAM_CHAT_ID=-1001234567890
   TELEGRAM_ALLOWED_USER_IDS=123456789,987654321
   ```

5. **Actívalo** en la configuración y reinicia Netwatch:

   ```yaml
   telegram:
     enabled: true
     timezone: "Europe/Madrid"
   telegram_bot:
     commands_enabled: true
     actions_enabled: false   # true: también reconocer, resolver, silenciar…
   ```

6. Escribe `/estado`.

Las credenciales se leen al arrancar: cambiarlas necesita un reinicio, `SIGHUP` no las recarga.
Todas las opciones están en [CONFIGURATION.md](CONFIGURATION.md#telegram-configuration).

## Preguntar

`/estado` dice cómo está todo y trae los botones para llegar a lo demás. Cada respuesta tiene los
suyos: de una incidencia se pasa a su cronología, a sus causas y al elemento; de un elemento, a su
historial y a sus incidencias. «🔄 Actualizar» vuelve a escribir el mensaje con lo que hay ahora,
y la última línea dice de cuándo es.

| Orden | También | Qué contesta |
|---|---|---|
| `/estado` | `/start`, `/menu`, `/status`, `/resumen` | Lo que está mal, y el menú |
| `/incidencias` | `/incidents`, `/incidentes` | Las abiertas; con `todas`, también las que acabaron |
| `/elementos` | `/elements` | Lo que tiene problemas; con `todos`, todo lo que se comprueba |
| `/buscar web` | `/search` | Cómo está algo, por su nombre o su dirección |
| `/historial` | `/timeline` | Lo que ha pasado en 24 horas |
| `/slo` | | Objetivos de disponibilidad y margen de error gastado |
| `/anomalias` | `/anomalies` | Latencias fuera de lo normal |
| `/capacidad` | `/capacity` | Lo que se agota y los enlaces con más tráfico |
| `/silencios` | `/silences` | Avisos en pausa |
| `/sitios` | `/sites` | Los Netwatch de otros sitios (solo en un central) |
| `/inventario` | `/inventory` | Lo que no es como debería |
| `/netwatch` | | El propio Netwatch: trabajos, base de datos, avisos |
| `/ayuda` | `/help` | Esta lista |

`/hosts`, `/interfaces`, `/rutas` (`/routes`), `/checks` (con `mal` o `bien`), `/eventos`
(`/events`) y `/metricas` (`/metrics`) dan las listas en bruto. Con un número, ese número de filas:
`/checks mal 20`.

También vale **escribir el nombre de algo**, sin orden: `web`, `10.0.0.5` o «¿cómo está la
tienda?». Si hay varios que encajan, el bot da a elegir.

En un grupo el bot solo atiende las órdenes, las respuestas a sus mensajes y lo que lo menciona
(`@tu_bot web`). Telegram no entrega las menciones a un bot con el modo privado activado, que es lo
normal: para eso, hazlo administrador del grupo o quita ese modo con `/setprivacy` en @BotFather.

### Qué significa cada color

| | Estado |
|---|---|
| 🔴 | Caído: han fallado seguidas las comprobaciones que marca `scheduler.consecutive_failures_threshold` |
| 🟠 | La última ha fallado, pero aún no las suficientes |
| 🟡 | Responde, pero su incidencia no ha terminado, o tiene otra abierta |
| ⚪ | Sin datos recientes: debería comprobarse y no hay resultados |
| 🟢 | Responde |

## Actuar

Con `telegram_bot.actions_enabled: true` aparecen más botones. Sin él, el bot solo enseña, y un
botón antiguo de los que actúan contesta que no se puede.

| Botón | Dónde | Qué hace |
|---|---|---|
| ✋ Me ocupo | Incidencia, aviso y recordatorio | La reconoce |
| ✅ Resolver, 🔒 Cerrar | Incidencia | Pide confirmación. Una incidencia resuelta a mano no vuelve a avisar hasta que el problema se arregle y se repita; una cerrada no se puede reabrir |
| 🔕 Silenciar | Incidencia, elemento y aviso | Pregunta cuánto tiempo (1 h, 4 h, 1 día o 7 días). Lo que siga mal al acabar se avisa entonces |
| 🔔 Quitar | Silencios | Pide confirmación |
| 🚫 Es normal | Anomalías | La marca como falso positivo: no se vuelve a avisar de lo mismo en 30 días |

Quien pulsa queda escrito como autor (`telegram:ana (123456789)`) en la incidencia, en el silencio y
en el log, y el cambio se anuncia en el chat como cualquier otro.

## Quién puede

El bot **solo atiende al chat `TELEGRAM_CHAT_ID`** y, en él, **a los usuarios de
`TELEGRAM_ALLOWED_USER_IDS`**. Si la lista falta o no tiene ningún número válido, no escucha a nadie.

- A quien no está en la lista no se le contesta. Si pulsa un botón, ve «No tienes permiso para usar
  este bot». La primera vez sale en el log con su número, y todas cuentan en
  `telegram_auth_denied_total`.
- **Los avisos y las respuestas los lee todo el chat**, también quien no está en la lista. El bot
  enseña lo que podría leer un `viewer` de la API: ni direcciones MAC, ni conversaciones de red, ni
  el filtro o el motivo de una captura.
- Quien está en la lista puede hacer todo lo que permita `actions_enabled`: no hay roles.
- Lo que se pidió con Netwatch parado se descarta al arrancar, para que un botón pulsado hace horas
  no haga nada.
- Cada usuario tiene un límite de peticiones por minuto (`per_user_rate_limit`), y hay otro para el
  chat (`per_chat_rate_limit`).

## Avisos

### Incidencias

Cada incidencia se anuncia al abrirse, si empeora, cuando alguien la reconoce y cuando se resuelve o
se cierra. Los mensajes que siguen al primero le contestan, de modo que Telegram los enseña juntos.

```text
🔴 Incidencia nueva · crítica
Check failed: web
http web.example.com: connection refused. Needed by tienda
Elemento: web (servicio · http)
25/12/2026 14:05 CET

[🔎 Cómo está] [✋ Me ocupo] [🔕 Silenciar]
```

Los botones salen si el bot contesta a alguien, y los dos últimos, si puede actuar. Al pulsarlos el
aviso se queda como estaba.

Abren una incidencia los checks que fallan, las reglas de alerta, los SLO, las anomalías, la
capacidad, el inventario, los detectores de tráfico, los trabajos de Netwatch que dejan de funcionar
y, en un central, los agentes que dejan de dar señales. Lo que cubre un silencio, o explica la caída
de algo de lo que depende, espera ([API.md](API.md)).

### Recordatorio de lo que nadie atiende

Con `telegram.reminder_minutes: 60`, cada hora llega la lista de las incidencias que siguen sin
reconocer, si alguna lleva así al menos ese tiempo. No cuenta las que están en silencio ni las que
son consecuencia de otra. Reconocer una la saca de la lista. Tras un reinicio, el primero espera el
tiempo completo.

### Resumen diario

Con `telegram.daily_summary: "09:00"`, a esa hora de `telegram.timezone`: cómo está todo y, de las
últimas 24 horas, cuántas incidencias hubo, qué no respondió siempre, qué objetivos están en peligro
y qué se agota en menos de 30 días. Si el equipo estaba suspendido a esa hora, llega al despertar; si
Netwatch estaba parado, ese día no hay.

### Lo que no abre una incidencia

`telegram.events` elige qué más se cuenta. Se mira cada minuto y lo nuevo llega en un solo mensaje,
sin repetir lo que es igual:

| Valor | Cuándo |
|---|---|
| `started` | Netwatch arranca, con lo que quedó abierto |
| `topology_changed` | La red cambia: elementos que aparecen, desaparecen o cambian. No cuenta los vecinos que van y vienen |
| `snmp_trap` | Un dispositivo manda un trap o un inform (`snmp.traps`) |
| `packet_capture` | Alguien empieza una captura de paquetes |

### Alertmanager

Con `telegram.forward_alertmanager: true`, cada `POST /api/v1/alerts/webhook` se formatea y se
envía. Si Telegram falla, el webhook responde `502` para que Alertmanager reintente. No configures
además `telegram_configs` en `alertmanager.yml`, o cada alerta llegará dos veces. Con
`auth.enabled: true` el webhook necesita un token de Netwatch en
`http_config.authorization.credentials` (o `credentials_file`).

El mensaje lleva `🔥`, `⚠️` o `🔔` según la gravedad, o `✅ [RESOLVED]`; hasta 10 alertas, y cada valor
recortado a 300 caracteres. Se admiten hasta 200 alertas por petición.

## Enviar desde la web o la API

La página **Telegram** de la web ([WEB.md](WEB.md)) usa estas rutas ([API.md](API.md#telegram)):

| Ruta | Rol | Uso |
|---|---|---|
| `GET /api/v1/telegram/status` | cualquiera | Si se puede enviar. El chat sale enmascarado y el token, nunca |
| `POST /api/v1/telegram/messages` | `operator` | Mensaje libre, de texto o en el HTML de Telegram |
| `POST /api/v1/telegram/alertmanager` | `operator` | Una alerta con el formato de Alertmanager; con `?dry_run=true` solo devuelve el texto, a cualquiera |
| `GET /api/v1/alerts/received` | cualquiera | Las últimas 50 notificaciones del webhook, que se pierden al reiniciar |

Se intenta una sola vez, y el resultado se ve al momento: `400` si Telegram rechaza el mensaje,
`502` si no responde y `503` si no está configurado. El log guarda quién envió y cuántos caracteres,
no el texto.

## Entrega

- Los avisos van a una cola de 256 mensajes que se entrega en orden y aparte: un Telegram lento o
  caído no retrasa las incidencias ni la API. Si se llena, lo nuevo se descarta y se cuenta.
- **Sin conexión, los avisos esperan**: se intenta cada vez más despacio, hasta una vez por minuto,
  durante un día. Cuando la red vuelve llegan en orden y con su hora. El recordatorio, el resumen y
  las novedades esperan a que la cola se vacíe, y entonces cuentan cómo está todo en ese momento.
- Si Telegram contesta con un error se repite hasta `max_retries` veces: tras un `429`, cuando lo
  pide; tras un `5xx`, a los 5, 10, 20 s… (`retry_backoff_seconds`). Nunca se esperan más de 5
  minutos. Los demás `4xx` no se repiten.
- La cola está en memoria: lo que no se haya entregado al parar se pierde. Al arrancar tampoco se
  cuentan las novedades de antes; con el evento `started` se ve lo que quedó abierto.
- `netwatch_notifications_total{channel, outcome}` (`sent`, `failed`, `dropped`) y
  `netwatch_notification_retries_total{channel}` lo miden. Avisan las reglas
  `NetwatchNotificationsFailing` (algo no se entregó) y `NetwatchNotificationsWaiting` (no hay
  conexión).

## Si algo no va

| Síntoma | Causa y arreglo |
|---|---|
| El bot no contesta a nadie | Mira el log: `TELEGRAM_ALLOWED_USER_IDS` vacía, o `commands_enabled: false` |
| No te contesta a ti | Tu número no está en la lista: el log lo dice la primera vez que escribes. O estás en otro chat |
| `Another process uses the same token` | Otro proceso (otro Netwatch, o un webhook) lee los mensajes del mismo bot. Solo puede hacerlo uno: páralo, borra el webhook o crea otro bot |
| `Is TELEGRAM_BOT_TOKEN right?` | Telegram no reconoce el token |
| No arranca: `commands_enabled needs a number in TELEGRAM_CHAT_ID` | `@canal` sirve para avisar, pero no para contestar |
| En un grupo no ve las menciones | El modo privado del bot: mira [Preguntar](#preguntar) |
| Las horas no son las tuyas | `telegram.timezone`: por defecto es UTC |

## Límites

- Un solo chat, y las mismas personas para todo.
- Sin *webhook* de entrada: el bot pregunta a Telegram (`getUpdates`), así que no hace falta abrir
  ningún puerto.
- El límite de 20 mensajes por segundo no se puede cambiar.

## Pruebas

Se prueba contra un Telegram simulado que se comporta como el real (retiene `getUpdates`, olvida lo
confirmado y rechaza el HTML que no vale). **El envío a la API real de Telegram no está
verificado.**

| Archivo | Qué cubre |
|---|---|
| `tests/telegram_bot_tests.rs` | Preguntar, actuar, quién puede y la escucha. Una de las pruebas pulsa todos los botones a los que se llega y comprueba cada mensaje |
| `tests/telegram_digest_tests.rs` | Recordatorio, resumen diario y eventos |
| `tests/notification_delivery_tests.rs` | Reintentos, orden y un Telegram lento |
| `tests/telegram_api_tests.rs` | Las rutas de la API y el webhook |
| `scripts/compose_smoke.sh` | Alertmanager → Netwatch → Telegram simulado, en el stack de Compose |
