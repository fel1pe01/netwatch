# Interfaz web de Netwatch

## Inicio

1. Configura y arranca Netwatch siguiendo [SETUP.md](SETUP.md). Abre
   `http://127.0.0.1:8080/` o el origen donde esté publicado; en Compose el
   puerto publicado por defecto es `8085`.
2. Introduce el token en **Token de API** y pulsa **Conectar** (cómo obtener
   uno: [AUTH.md](AUTH.md)). La cabecera por
   defecto es `Authorization`; si has configurado `auth.token_header`, indica
   su nombre. El token se envía como `Bearer`, únicamente a la API del mismo
   origen, y permanece en memoria hasta cerrar o recargar la página. Si marcas
   **Recordar en esta pestaña**, se guarda en `sessionStorage`: sobrevive a las
   recargas de esa pestaña y se borra al cerrarla (o al desmarcar la casilla).
   No lo actives en equipos compartidos.
3. La actualización automática consulta cada 15 segundos mientras la pestaña
   está visible. Puedes desactivarla o pulsar **Actualizar**. No es streaming:
   los datos dependen también del intervalo de los trabajos configurados. Una
   advertencia indica si falla alguna consulta; los datos anteriores pueden
   quedar visibles y estar desactualizados.

La página y sus recursos son públicos para que el navegador pueda cargarlos;
esto no hace pública la API. Si auth está activada, las consultas requieren un
token válido y las transiciones de incidentes y silencios requieren operador o
administrador. El token y las respuestas pueden revelar información sensible:
utiliza localhost o un proxy HTTPS de confianza con control de acceso. Netwatch
no ofrece TLS de servidor por sí mismo.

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
`/#incidents`…): puedes recargar, usar favoritos o compartir el enlace (el
token nunca forma parte de la URL). La categoría activa se marca con
`aria-current` para lectores de pantalla.

- **Resumen**: estado HTTP del agente, dispositivos, checks totales y
  **fallidos** (`success=false`), incidentes totales y **abiertos**
  (`state=open`); las tarjetas con valores problemáticos se resaltan. Incluye
  los cinco incidentes más recientes y la latencia de los últimos resultados
  (los puntos rojos son checks fallidos).
- **Topología**: grafo dirigido del último ciclo persistido. Selecciona un nodo
  con ratón o teclado para ver sus propiedades. Los colores representan el
  estado; las flechas y sus descripciones representan las relaciones. El grafo
  está vacío hasta que se descubre y persiste la topología.
- **Inventario**, **Monitorización**, **Incidentes**, **SNMP y tráfico** y
  **Capacidad y SLO**: selecciona un recurso y, si hace falta, introduce los
  parámetros de consulta como `limit=50&offset=0`. Hay accesos directos a
  **Checks fallidos** e **Incidentes abiertos**. En las respuestas paginadas,
  **Anterior**/**Siguiente** ajustan `offset` según `limit`. **Filtrar filas**
  busca texto solo en las filas ya cargadas (no consulta la API). Las fechas
  ISO se muestran en hora local (la original aparece al pasar el ratón), y los
  booleanos y estados (`state`, `status`, `severity`, `success`…) como
  etiquetas de color. Consulta [API.md](API.md) para filtros, límites y
  significado de los campos.
- Para el histórico SNMP usa, por ejemplo,
  `target_id=router1&if_index=2`; la gráfica muestra la tasa de **entrada** en
  bps. La tabla incluye también la salida. Requiere histórico SNMP habilitado y
  muestras guardadas.
- Para un SLO introduce, por ejemplo, `entity_id=web&target=99.9&window=24h`.
- **Operaciones** permite ping y TCP ad hoc, consultar incidentes e hipótesis,
  reconocer/resolver/cerrar incidentes, confirmar hipótesis, crear/cancelar
  silencios y generar el informe de capacidad. Selecciona una operación, indica
  el ID cuando corresponda y edita el JSON. Las operaciones que no son GET
  solicitan confirmación. La API sigue validando datos, políticas SSRF y
  permisos; los errores aparecen en pantalla. El campo `actor` de confirmación
  de hipótesis lo recibe la API en el propio cuerpo de la petición.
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
  aparecen aquí y en el aviso superior.

## Limitaciones

La interfaz no configura trabajos, reglas, destinos, Telegram ni el agente:
estas opciones siguen estando en YAML/variables de entorno o en el CLI. No
hay una API de consulta específica para drift, anomalías o reglas de alertas:
pueden observarse sus eventos/incidentes y métricas cuando corresponda. Las
VLAN, subredes y gateways de inventario son endpoints de marcador de posición,
no inventario implementado.

## Grafana y Prometheus integrados

En cada categoría introduce la URL completa accesible **desde el navegador** y
pulsa **Mostrar**; también hay un enlace para abrirla aparte. Por ejemplo, con
los puertos predeterminados de Compose en la misma máquina:

- Grafana: `http://localhost:3000/`
- Prometheus: `http://localhost:9090/`

Los servicios deben estar arrancados (por ejemplo, con el perfil `full` de
Compose). No se incluyen credenciales en las URL ni se comparte el token de
Netwatch. Cada servicio conserva su propia sesión y sus controles de acceso.
Las URL se mantienen solo durante la vida de la página. El navegador puede
bloquear HTTP dentro de una página HTTPS, cookies de terceros o marcos
prohibidos por `X-Frame-Options`/CSP. En estos casos, usa el enlace externo o
configura el servicio y el navegador de manera apropiada.

Grafana bloquea la incrustación por defecto: para habilitarla explícitamente,
configura `GF_SECURITY_ALLOW_EMBEDDING=true` en su despliegue y reinícialo.
Esto cambia su protección contra clickjacking; limita las redes y los orígenes
permitidos mediante tu proxy y mantén la autenticación. La sesión de Grafana
puede requerir ajustes de cookies según los dominios y el navegador; no actives
acceso anónimo solo para que funcione el marco. Prometheus tampoco obtiene
autenticación de Netwatch: protégelo mediante un proxy o una red restringida y
comprueba sus cabeceras de seguridad. Las URL deben ser de un origen distinto
al de Netwatch; la interfaz rechaza credenciales en la URL.

Si un panel no carga, comprueba el servicio directamente, su URL y puerto, las
cabeceras del proxy, la sesión y la consola del navegador. La interfaz no puede
detectar de forma fiable por qué un navegador bloquea un iframe.

## Pruebas de la interfaz

Requieren Node.js 20 o posterior. En la raíz del repositorio:

```bash
npm ci
npx playwright install chromium
npm run test:web
```

Las pruebas abren Chromium en modo headless contra un servidor local con
respuestas de API simuladas: comprueban autenticación, gráficas, topología,
navegación por URL, formato/paginación/filtro de tablas, consultas,
operaciones, marcos y la página de Telegram (escape del texto plano, vista
previa HTML segura, confirmación, alertas en formato Alertmanager, reenvío de
recibidas, errores y estado no configurado). Los endpoints reales de Telegram
se prueban en Rust en `tests/telegram_api_tests.rs` contra una Bot API simulada. No sustituyen una prueba de integración con
una instancia real de Netwatch ni comprueban una instalación real de Grafana o
Prometheus. En Linux puede ser necesario instalar las dependencias de Chromium
con `npx playwright install-deps chromium`.
