# Interfaz web de Netwatch

## Inicio

1. Configura y arranca Netwatch siguiendo [SETUP.md](SETUP.md). Abre
   `http://127.0.0.1:8080/` o el origen donde esté publicado; en Compose el
   puerto publicado por defecto es `8085`.
2. Introduce el token en **Token de API** y pulsa **Conectar**. La cabecera por
   defecto es `Authorization`; si has configurado `auth.token_header`, indica
   su nombre. El token se envía como `Bearer`, únicamente a la API del mismo
   origen, y permanece en memoria hasta cerrar o recargar la página.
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

## Demo local con token temporal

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

- **Resumen**: estado HTTP del agente, totales, incidentes recientes y latencia
  de los últimos resultados con medición. El total de incidentes incluye todos
  los estados; no es un contador exclusivo de incidentes abiertos.
- **Topología**: grafo dirigido del último ciclo persistido. Selecciona un nodo
  con ratón o teclado para ver sus propiedades. Los colores representan el
  estado; las flechas y sus descripciones representan las relaciones. El grafo
  está vacío hasta que se descubre y persiste la topología.
- **Inventario**, **Monitorización**, **Incidentes**, **SNMP y tráfico** y
  **Capacidad y SLO**: selecciona un recurso y, si hace falta, introduce los
  parámetros de consulta como `limit=50&offset=0`. Las tablas muestran la
  respuesta de la API y su paginación; usa `offset` para ver otras páginas.
  Consulta [API.md](API.md) para filtros, límites y significado de los campos.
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
consultas, operaciones y marcos. No sustituyen una prueba de integración con
una instancia real de Netwatch ni comprueban una instalación real de Grafana o
Prometheus. En Linux puede ser necesario instalar las dependencias de Chromium
con `npx playwright install-deps chromium`.
