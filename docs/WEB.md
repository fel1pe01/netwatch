# Interfaz web de Netwatch

## Inicio

1. Configura y arranca Netwatch siguiendo [SETUP.md](SETUP.md). Abre
   `http://127.0.0.1:8080/` o el origen donde esté publicado; en Compose el
   puerto publicado por defecto es `8085`.
2. Introduce el token en **Token de API** y pulsa **Conectar**. Para crear
   uno: `./scripts/api_token.py create web --role operator`, arranca Netwatch
   (si ya estaba en marcha, `pkill -HUP -x netwatch`) y copia el valor con `grep '^NETWATCH_WEB_TOKEN=' .env | cut -d= -f2-`
   (guía paso a paso, también para Docker Compose:
   [AUTH.md](AUTH.md#crear-un-token-y-usarlo-en-la-web)). La cabecera por
   defecto es `Authorization`; si has configurado `auth.token_header`, indica
   su nombre. El token se envía como `Bearer`, únicamente a la API del mismo
   origen, y permanece en memoria hasta cerrar o recargar la página. Si marcas
   **Recordar en esta pestaña**, se guarda en `sessionStorage`: sobrevive a las
   recargas de esa pestaña y se borra al cerrarla (o al desmarcar la casilla).
   No lo actives en equipos compartidos. Al conectar con otro token se borra de
   la página lo que se había mostrado con el anterior.
3. La actualización automática consulta cada 15 segundos mientras la pestaña
   está visible, y espera mientras haya texto seleccionado: arriba pone entonces
   «En pausa desde», con la hora de los datos. Puedes desactivarla o
   pulsar **Actualizar**. No es streaming: los datos dependen también del intervalo
   de los trabajos configurados. Si falla alguna consulta, un aviso dice por qué y
   lo que no se ha podido leer lo pone («No se ha podido leer»): no es lo mismo que
   no tener datos. Lo que falla al pulsar un botón se dice en otro aviso, que sigue
   ahí hasta la siguiente acción. La ventana de un incidente, que tapa la página,
   tiene también esos dos avisos.

La página y sus recursos son públicos para que el navegador pueda cargarlos;
esto no hace pública la API. Si auth está activada, las consultas requieren un
token válido y las transiciones de incidentes y silencios requieren operador o
administrador. El token y las respuestas pueden revelar información sensible:
utiliza localhost, el HTTPS de Netwatch (`tls`,
[CONFIGURATION.md](CONFIGURATION.md#tls-configuration)) o un
proxy HTTPS de confianza con control de acceso.

## Arranque automático con `scripts/web_demo.sh`

El script hace todo lo de la sección siguiente: compila, crea una
configuración temporal con auth y Telegram, arranca el servidor en
`127.0.0.1:18080`, comprueba que responde e imprime la URL y el token. Lee del
`.env` de la raíz (sin ejecutarlo) `TELEGRAM_BOT_TOKEN`, `TELEGRAM_CHAT_ID` y,
opcionalmente, `NETWATCH_WEB_TOKEN` (token para entrar en la web; si falta se
genera uno aleatorio en cada arranque). `API_TOKEN` no se usa: es el token que
los synthetic checks envían a servicios externos.

```bash
./scripts/web_demo.sh                  # compila y arranca; Ctrl+C para parar
./scripts/web_demo.sh --test-webhook   # además envía una alerta de prueba al webhook
./scripts/web_demo.sh --help           # opciones: --port, --env-file, --role,
                                       # --no-forward, --no-build, --keep
```

Abre la URL que imprime (`http://127.0.0.1:18080/#telegram`), pega el token y
pulsa **Conectar**. Con credenciales de Telegram se activan `telegram.enabled` y
`telegram.forward_alertmanager` (desactívalo con `--no-forward`); sin ellas la
web funciona sin envíos. Con `--test-webhook` y reenvío activo, la alerta de
prueba **se publica en tu canal**. La base y la configuración van a un
directorio temporal que se borra al salir (salvo `--keep`); el log se indica en
el resumen. El rol por defecto es `operator` (`--role viewer` para comprobar
que los envíos quedan bloqueados).

## Demo local con token temporal (paso a paso)

Desde la raíz del repositorio, compila el servidor y prepara una configuración
aislada. Necesitas Python 3 para generar el token:

```bash
cargo build --locked --release
DEMO_DIR="$(mktemp -d)"
chmod 700 "$DEMO_DIR"
cp config.example.yaml "$DEMO_DIR/config.yaml"
export NETWATCH_DEMO_TOKEN="$(python3 -c 'import secrets; print(secrets.token_urlsafe(32))')"
```

Edita la sección `auth` de `$DEMO_DIR/config.yaml` para sustituir `tokens: {}`
por la siguiente configuración. Conserva literalmente la referencia a la
variable; **no escribas el valor del token en el archivo**:

```yaml
auth:
  enabled: true
  tokens:
    "${NETWATCH_DEMO_TOKEN}":
      username: "demo"
      role: "operator"
      permissions: ["Read", "Write"]
```

Antes de arrancar, muestra y copia el token en la misma terminal:

```bash
printf '%s\n' "$NETWATCH_DEMO_TOKEN"
```

Arranca el servidor desde la raíz del repositorio, en esa misma terminal:

```bash
NETWATCH_LISTEN=127.0.0.1:18080 \
NETWATCH_STORAGE_PATH="$DEMO_DIR/netwatch.sqlite" \
  ./target/release/netwatch --config "$DEMO_DIR/config.yaml"
```

La interfaz forma parte del servidor: no hay que arrancar un proceso web
adicional. Abre `http://127.0.0.1:18080/`, pega el token en **Token de API** y
pulsa **Conectar**. La variable de entorno solo está disponible en la terminal
donde se exportó y en sus procesos hijos; una terminal nueva no la hereda.

Esta demo escucha solo en localhost, utiliza una base nueva y no contiene datos
de ejemplo: el descubrimiento y los checks configurados necesitan tiempo para
generar resultados. El operador puede cambiar incidentes y silencios. No uses
el token en producción ni compartas la terminal; cuando termines, detén el
servidor con `Ctrl+C`, cierra la página y ejecuta `unset NETWATCH_DEMO_TOKEN`.
El directorio temporal contiene la base de datos de la demo; elimínalo
manualmente cuando ya no lo necesites.

## Navegación

Cada categoría tiene su propia dirección (`/#topology`, `/#telegram`,
`/#incidents`…), y también cada recurso con sus parámetros
(`/#monitoring/Checks%20fallidos?limit=20&success=false`): puedes recargar, usar
favoritos, volver con **Atrás** o compartir el enlace (el token nunca forma parte
de la URL). La categoría activa se marca con `aria-current` para lectores de
pantalla.

- **Resumen** dice qué no va bien ahora (`GET /api/v1/overview`): cuántas entidades
  están caídas, cuántas tienen problemas (la última comprobación ha fallado, se
  están recuperando o responden con un incidente en curso), de cuántas no hay datos
  recientes, los incidentes que nadie ha reconocido y cómo está el propio Netwatch
  (no puede guardar, tiene trabajos que fallan o no sabe nada de otro sitio). Que no
  haya nada caído solo sale en verde si Netwatch mide y guarda, y si hay datos
  recientes de todo. Debajo,
  la lista de lo que no va bien, lo peor primero, con el error y desde cuándo; los
  incidentes en curso; y la latencia de los últimos resultados (en rojo, los que
  fallaron).
- **Topología**: grafo dirigido del último ciclo persistido. Selecciona un nodo
  con ratón o teclado para ver sus propiedades. Los colores representan el
  estado; las flechas y sus descripciones representan las relaciones. El grafo
  está vacío hasta que se descubre y persiste la topología. Si algún agente
  remoto ha enviado la suya (multi-sitio), **Red descubierta por** permite verla.
  **Ver el detalle**, junto al nodo elegido, abre todo lo que se sabe de él (no
  aparece en la topología de un agente remoto: sus ids son de su red).
- **Detalle** reúne lo que se sabe de una entidad: cómo está ahora (según sus
  checks o, si nadie la comprueba, según la topología), disponibilidad,
  latencia, pérdida de paquetes, incidentes y anomalías en curso, una gráfica por
  protocolo de los 200 últimos checks, la cronología, sus relaciones (cada una con el
  estado que dicen sus checks o, si nadie la comprueba, el último descubrimiento) y sus
  propiedades; si responde por SNMP, también la CPU, la memoria y las interfaces. La
  actualización automática pide cada vez cómo está; lo demás, cuando tiene novedades o
  al cabo de un minuto.
  Escribe su id o elígela de la lista. **Periodo** (24 horas, 7 o
  30 días) cambia la disponibilidad y la cronología. **Comprobar ahora** (desde el
  2026-12-31, con un token de operador) es para quien acaba de arreglarla: la comprueba
  sin esperar a su turno y dice qué ha salido. Cuenta como cualquier otro check, así que
  si ya funciona termina su incidente. **Silenciar sus avisos** los
  calla entre 1 y 24 horas, con el motivo, tras confirmar de qué entidad y hasta
  cuándo; para silencios programados o por
  etiqueta, está **Operaciones**. Cada entidad tiene su
  dirección (`/#detail/web`; los caracteres especiales van codificados,
  `/#detail/web%2Fshop`), y a ella llevan los `entity_id` y `target_id` de las
  tablas, salvo en las filas que envía un agente remoto. La disponibilidad se
  redondea hacia abajo: con un solo fallo nunca pone 100 %.
- En las gráficas de latencia, un check fallido es una marca roja sobre el eje y
  corta la línea; no cuenta para el máximo ni la media. Al pasar el ratón, o con
  las flechas del teclado si la gráfica tiene el foco, aparecen el valor, la
  fecha y el error de cada punto.
- En **Incidentes** (y donde aparezca uno: Resumen, Detalle), cada fila tiene lo que
  se puede hacer: **Reconocer**, **Resolver** o **Cerrar**, con un motivo opcional. Al
  pulsar su título se abre una ventana con la descripción, las causas probables (que se
  pueden confirmar o descartar), quién ha hecho qué y **Descargar el informe**, en
  Markdown. Mientras está abierta se actualiza con la página. **Silencios** tiene
  **Quitar** (uno que se repite se quita entero), y **Anomalías**, **Falso positivo**: no se
  vuelve a avisar de ella en 30 días. Todo esto necesita un token de operador; con otro,
  un aviso lo dice.
- **Inventario** (con subredes, gateways, VLAN, los vecinos del host y las
  versiones de la topología), **Monitorización**, **Incidentes**, **SNMP y
  tráfico** (con los traps e informs recibidos y los vecinos LLDP),
  **Flujos**, **Multi-sitio** y **Capacidad y SLO**: selecciona un recurso y, si
  hace falta, introduce los parámetros de consulta como `limit=50&offset=0`. Hay
  accesos directos a
  **Checks fallidos** e **Incidentes abiertos**. En las respuestas paginadas,
  **Anterior**/**Siguiente** ajustan `offset` según `limit`. **Filtrar filas**
  busca texto solo en las filas ya cargadas (no consulta la API). Las columnas y las
  palabras fijas están en español; al pasar el ratón aparece el nombre que usan la
  API y sus filtros (`entity_id`, `open`). Lo que escribe el servidor (errores, títulos
  de los incidentes) se muestra como llega. Las fechas
  ISO se muestran en hora local (la original aparece al pasar el ratón), y los
  booleanos y estados (`state`, `status`, `severity`, `success`…) como
  etiquetas de color. Los bytes y los bps se abrevian (`1.5 Mbps`; el valor
  exacto aparece al pasar el ratón). Consulta [API.md](API.md) para filtros, límites y
  significado de los campos.
- **Multi-sitio** (desde el 2026-12-23) compara cómo ve cada sitio los mismos
  destinos: un panel por destino con la latencia media de cada sitio, el más
  rápido primero, y si responde en todos, solo en algunos o en ninguno. Al pasar
  el ratón o enfocar un sitio con el teclado aparecen el p95, la diferencia con
  el más rápido, la disponibilidad y las muestras; la tabla tiene los mismos
  datos. `window` admite `15m`, `1h`, `6h`, `24h` y `7d`, y `target=` limita la
  vista a un destino (los paneles muestran los 12 primeros). También lista los
  **Agentes** y sus resultados y eventos. Necesita
  agentes que envíen a esta instancia
  ([OPERATIONS.md](OPERATIONS.md#multi-site-deployment)).
- **Flujos** (rol operador) responde a quién usa la red, con los registros
  NetFlow e IPFIX. En **Quién usa la red**, `group` elige qué se compara: `src`,
  `dst`, `conversation`, `service`, `protocol`, `exporter`, `input_interface` u
  `output_interface`; con `address=` se ve solo lo de un equipo. **Hallazgos**
  lista los escaneos y el tráfico anómalo que han detectado las **Reglas**.
  Necesita `flows.enabled` y equipos que exporten
  ([OPERATIONS.md](OPERATIONS.md#flow-records-netflow-and-ipfix)).
- **Capturas** (rol administrador) guarda los paquetes de una interfaz durante
  un rato. Elige la interfaz, la duración y, para acotar, la dirección, el
  protocolo y el puerto. El motivo es obligatorio y queda registrado con tu
  usuario. La tabla tiene las 50 últimas, con **Parar**, **Descargar** (un
  `.pcap` para Wireshark) y **Borrar**. Solo se guardan las cabeceras, salvo que
  el servidor permita el contenido (`capture.allow_payload`) y lo marques en el
  formulario. Necesita `capture.enabled` y permisos para tcpdump
  ([OPERATIONS.md](OPERATIONS.md#packet-captures)).
- Los históricos SNMP piden el dispositivo: `target_id=router1&if_index=2` para
  el tráfico de entrada y salida de una interfaz, `target_id=router1` para la
  CPU y la memoria. Requieren histórico SNMP habilitado y muestras guardadas.
  Mientras a un parámetro le falte el valor, no se consulta nada.
- Para un SLO introduce, por ejemplo, `entity_id=web&target=99.9&window=24h`.
- En **Incidentes**, **Causas probables** agrupa lo que falla a la vez por lo que
  tiene en común: qué lo explica, con qué confianza y a quién afecta (`explains`).
  **Cronología** pone en una sola lista las caídas, anomalías, alertas, cambios de
  la red, incidentes y silencios; con `entity_id=` se ve solo lo de una entidad y
  aquello de lo que depende. **Reglas de alerta** enseña las de la configuración, cuándo
  saltan y dónde lo están haciendo ahora (`firing`): «reconocida» si alguien ha reconocido
  su incidente, y «aplazada» si no lo tiene porque la explican un silencio u otra caída.
- **Operaciones** es para lo que no tiene un botón en otra página: ping y TCP ad
  hoc, silencios programados o por etiqueta, tipo o subred, el informe de capacidad y
  lo mismo que hacen los botones de los incidentes, a partir de un ID. Selecciona una
  operación, indica el ID cuando corresponda y edita el JSON. Las operaciones que no
  son GET solicitan confirmación. La API sigue validando datos, políticas SSRF y
  permisos; los errores aparecen en pantalla. Mientras no llega la respuesta, el botón
  queda desactivado.
  Para silencios recurrentes y demás campos, consulta [API.md](API.md).

## Telegram

Envía mensajes al chat o canal de Telegram configurado mediante el bot de
Netwatch. Requiere `telegram.enabled: true` y las variables
`TELEGRAM_BOT_TOKEN` y `TELEGRAM_CHAT_ID` en el servidor (ver
[TELEGRAM.md](TELEGRAM.md)); la cabecera indica si está **Configurado** y
muestra el destino enmascarado. Si no lo está, los botones de envío aparecen
deshabilitados (la vista previa sigue funcionando). Enviar requiere un token
de operador o administrador, y cada envío pide confirmación.

- **Mensaje personalizado**: escribe el texto (máximo 4096 caracteres, con
  contador) o parte de una plantilla. En **Texto plano** se envía literalmente;
  en **HTML de Telegram** se admiten `<b>`, `<i>`, `<u>`, `<s>`, `<code>`,
  `<pre>`, `<blockquote>`, `<a href>`, etc. **Sin sonido** entrega el mensaje
  sin notificación sonora.
- **Alerta de Alertmanager**: compón una alerta (nombre, severidad, estado,
  instancia, resumen y descripción). **Vista previa** muestra el mensaje con el
  mismo formato que el reenvío del webhook, sin enviarlo.
- **Vista previa**: representa el mensaje como lo verá el canal. Solo se
  representan las etiquetas de formato de Telegram; los enlaces se muestran
  como texto y nada se carga ni se ejecuta.
- **Recibidas de Alertmanager**: últimas notificaciones del webhook
  `/api/v1/alerts/webhook` desde el arranque (en memoria), con su estado y si se
  reenviaron automáticamente. Cada una puede previsualizarse o enviarse al
  canal.
- **Envíos de esta sesión**: resultado de cada envío desde esta página
  (se pierde al recargar). Los errores de Telegram, como HTML no válido,
  aparecen aquí y en el aviso superior. **Sin respuesta** quiere decir que no se
  sabe si ha llegado: mira el chat antes de enviarlo otra vez.

## Limitaciones

La interfaz no configura trabajos, reglas, destinos, Telegram ni el agente:
estas opciones siguen estando en YAML/variables de entorno o en el CLI. Tampoco
repite un check configurado cuando se le pide: hay que esperar a su intervalo. Las
páginas y los botones aparecen con cualquier token: si su rol no alcanza, un aviso
dice que no tiene permiso (403).

En un móvil, el panel del token se pliega cuando funciona; al tocar **Acceso a la
API** vuelve a abrirse.

## Grafana y Prometheus integrados

Las páginas **Grafana** y **Prometheus** del menú cargan el servicio sin
escribir ninguna URL:

- **Grafana** abre el dashboard *Netwatch Overview* en modo kiosko, con accesos
  directos a *Incidentes y operaciones* (`netwatch-operations`), la lista de
  dashboards y *Explorar*.
- **Prometheus** abre *Consultas* (`/graph`), con accesos a *Alertas*,
  *Targets* y *Reglas*.
- El **Resumen** muestra una tarjeta con el estado de cada servicio y un botón
  para abrirlo; en el menú lateral un punto verde, ámbar o rojo indica su
  estado.

### De dónde sale la dirección

1. `observability.<servicio>.url` en la config, o las variables
   `NETWATCH_GRAFANA_URL` / `NETWATCH_PROMETHEUS_URL` (dirección vista **por el
   navegador**).
2. Si no hay ninguna: el mismo host desde el que abres Netwatch con el puerto
   estándar, `http://<host>:3000` (Grafana) y `http://<host>:9090`
   (Prometheus). Con Compose en la misma máquina funciona sin configurar nada.
3. En **Dirección del servicio** (abajo, en cada página) se puede fijar otra
   solo para ese navegador (`localStorage`); **Restablecer** la quita. Si hay
   una guardada, el panel aparece abierto.

Cambia la URL solo si publicas los servicios en otros puertos
(`GRAFANA_PORT`/`PROMETHEUS_PORT`), en otro host o tras un proxy (se admite
subruta, por ejemplo `https://ops.example.com/grafana`). Se rechazan URL con
credenciales, consulta o fragmento, y las del mismo origen que Netwatch.

### Comprobación de estado

`GET /api/v1/observability` ([API.md](API.md)) hace que Netwatch compruebe cada
servicio (`/api/health` en Grafana, `/-/healthy` en Prometheus; 2 s de
espera, sin redirecciones) y si su respuesta prohíbe mostrarse en un marco
(`X-Frame-Options: deny|sameorigin` o `frame-ancestors 'none'|'self'`). La
comprobación usa `internal_url` (la dirección alcanzable **desde Netwatch**:
dentro de Compose `http://grafana:3000` y `http://prometheus:9090`, que
`compose.yaml` ya define), luego `url` y, si no hay, `http://127.0.0.1:<puerto>`.

| Estado | Qué muestra la página |
|--------|-----------------------|
| `operativo` | El servicio dentro del marco |
| `no incrustable` | Cómo habilitarlo y un enlace para abrirlo en otra pestaña (sin marco en blanco) |
| `sin conexión` / `con errores` | El motivo y `docker compose --profile observability up -d`, con **Reintentar** |
| `sin comprobar` | Sin token o sin permiso: se intenta cargar igualmente con la dirección por defecto |

El estado se refresca con **Actualizar** y cada 15 s si está activado, sin
recargar el marco. **Recargar** vuelve a cargar la página del servicio.

### Grafana: incrustación y acceso

`compose.yaml` configura Grafana con `GF_SECURITY_ALLOW_EMBEDDING=true` (sin
ella Grafana responde `X-Frame-Options: deny` y el navegador deja el marco en
blanco) y acceso anónimo de solo lectura (`GF_AUTH_ANONYMOUS_ENABLED`, rol
`Viewer`) para ver los dashboards sin iniciar sesión. Ese acceso no expone
más que Prometheus, que en la misma pila publica las mismas métricas sin
autenticación. Para exigir login, define `GRAFANA_ANONYMOUS_ENABLED=false`
en `.env` y recrea Grafana (`docker compose --profile observability up -d
grafana`): el formulario aparece dentro del marco y la sesión funciona mientras
Netwatch y Grafana compartan sitio (mismo host, distinto puerto; por ejemplo
ambos en `localhost`, no uno en `localhost` y otro en `127.0.0.1`).

Permitir la incrustación quita a Grafana su protección contra clickjacking:
fuera de una red de confianza, publica Grafana y Prometheus tras un proxy con
autenticación y limita los orígenes. Netwatch no les pasa su token ni
credenciales.

### Si no carga

- `sin conexión`: el servicio no está arrancado o `internal_url` no es la
  dirección correcta desde Netwatch (en Docker, `127.0.0.1` es el propio
  contenedor).
- `operativo` pero el marco muestra un error del navegador: Netwatch llega al
  servicio, pero tu navegador no con esa dirección. Ajusta `url` (o la
  dirección de este navegador) y prueba **Abrir en otra pestaña**.
- Página HTTPS con servicio HTTP: el navegador lo bloquea; publica el servicio
  por HTTPS.

## Pruebas de la interfaz

Requieren Node.js 20 o posterior. En la raíz del repositorio:

```bash
npm ci
npx playwright install chromium
npm run test:web
```

Las pruebas abren Chromium en modo headless contra un servidor local con
respuestas de API simuladas: comprueban autenticación, el resumen, gráficas, topología, detalle de una entidad,
las acciones de incidentes, silencios y anomalías, navegación por URL, formato/paginación/filtro de tablas, consultas,
operaciones, capturas (inicio, parada, descarga, borrado y permisos), Grafana/Prometheus (carga sin escribir URL, estados no incrustable y sin conexión, dirección por navegador, tarjetas del resumen) y la página de Telegram (escape del texto plano, vista
previa HTML segura, confirmación, alertas en formato Alertmanager, reenvío de
recibidas, errores y estado no configurado). Además, `axe-core` busca en todas las páginas del menú, con el ancho
de un escritorio y el de un móvil, barreras de accesibilidad que se puedan medir: contraste, controles sin nombre,
zonas a las que no llega el teclado. Con `SHOTS=<directorio> npm run test:web` queda ahí una imagen de cada
página, con datos de prueba. Los endpoints reales de Telegram
se prueban en Rust en `tests/telegram_api_tests.rs` contra una Bot API simulada, y
`/api/v1/observability` en `tests/observability_api_tests.rs` contra un Grafana y
un Prometheus simulados. No sustituyen una prueba con instancias reales; la
integración con los de `compose.yaml` se comprobó a mano el 2026-12-22, que eran
Grafana 11.1.0 y Prometheus 2.53.0 (ver [DOCKER.md](DOCKER.md)). Con los de ahora,
solo lo que prueba `./scripts/compose_smoke.sh`, que no abre la página. En Linux puede ser necesario instalar las dependencias de Chromium
con `npx playwright install-deps chromium`.
