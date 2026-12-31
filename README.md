# Netwatch

Agente modular de monitorización de red escrito en Rust (Tokio + Axum + SQLite). Descubre interfaces y rutas, ejecuta checks ICMP/TCP/DNS/HTTP/TLS, detecta drift y anomalías, correlaciona incidentes y expone una API REST y métricas Prometheus. Funciona en Linux, WSL y Windows, y compila para macOS ([qué cambia en cada uno](docs/SETUP.md#windows-y-macos)).

## Inicio rápido

Hay binarios para Linux, Windows y macOS en la [última versión](https://github.com/fel1pe01/netwatch/releases/latest), y una imagen de Docker,
`ghcr.io/fel1pe01/netwatch`: [cómo comprobar su firma y arrancarlos](docs/OPERATIONS.md#releases). Para compilar el
programa desde el código:

```bash
cargo build --locked --release                 # compilar
cp .env.example .env                           # variables de entorno (opcional con la config de ejemplo)
cp config.example.yaml config.yaml             # configuración
# añade un token en config.yaml → auth.tokens (ver "Autenticación" más abajo)
./target/release/netwatch --config config.yaml # arrancar (desde la raíz del repo)
```

En Windows el programa es `.\target\release\netwatch.exe`, y los scripts de Python se ejecutan con `python scripts\…`: los pasos, en [docs/SETUP.md](docs/SETUP.md#windows).

```bash
curl http://127.0.0.1:8080/health              # {"status":"ok"}
```

> Las migraciones SQL van embebidas en el binario (`sqlx::migrate!`): se puede ejecutar desde cualquier directorio. El `.env` sí se busca en el directorio actual o en uno superior.

## Interfaz web

Abre `http://127.0.0.1:8080/` e introduce el token de la API. Para crearlo:
`./scripts/api_token.py create web --role operator`, arranca Netwatch (si ya estaba
en marcha, `pkill -HUP -x netwatch`) y pega el valor (`grep '^NETWATCH_WEB_TOKEN=' .env | cut -d= -f2-`); paso a paso, también
con Docker, en [docs/AUTH.md](docs/AUTH.md#crear-un-token-y-usarlo-en-la-web). El panel muestra
topología, inventario, checks, incidentes, tráfico, flujos y capacidad; permite ejecutar
las operaciones disponibles, capturar paquetes y descargarlos, enviar mensajes personalizados y alertas de
Alertmanager al canal de Telegram mediante el bot, y ver Grafana y Prometheus
integrados (se cargan solos, con su estado; ver [docs/WEB.md](docs/WEB.md)).
La interfaz arranca junto al servidor, sin otro proceso. Para probarla en local
con los secretos de tu `.env`, ejecuta `./scripts/web_demo.sh` (detalles y
demo paso a paso en [docs/WEB.md](docs/WEB.md)).

## Comandos más usados

| Quiero… | Comando |
|---------|---------|
| Arrancar el servidor | `./target/release/netwatch --config config.yaml` |
| Comprobar la configuración | `./target/release/netwatch config validate --config config.yaml` |
| Ping ad-hoc | `./target/release/netwatch monitor ping 1.1.1.1` |
| Probar un puerto TCP | `./target/release/netwatch monitor tcp example.com 443` |
| Ver interfaces y rutas locales | `./target/release/netwatch discover local` |
| Informe de capacidad | `./target/release/netwatch capacity report --format json` |
| Ver interfaces por API | `curl -H "Authorization: Bearer $TOKEN" http://127.0.0.1:8080/api/v1/interfaces` |
| Métricas Prometheus | `curl http://127.0.0.1:8080/metrics` |
| Validar todo antes de push | `./scripts/check.sh` (`--quick`, `--skip-docker`, `--skip-audit`, `--skip-e2e`) |
| Tests | `cargo test --locked --all-targets --all-features --no-fail-fast` |
| Levantar el stack con Docker | `docker compose --profile full up -d` |

Todos los comandos con ejemplos (CLI, `curl`, Docker, operación, problemas frecuentes): **[docs/COMMANDS.md](docs/COMMANDS.md)**.

## Autenticación

Activada por defecto. Con `tokens: {}` todo `/api/v1/*` responde `401` (`/health` y `/metrics` son públicos). Añade un token en `config.yaml`:

```yaml
auth:
  enabled: true
  tokens:
    "TOKEN_LARGO_Y_ALEATORIO":       # python3 -c "import secrets; print(secrets.token_urlsafe(32))"
      username: "admin"
      role: "administrator"          # administrator | operator | viewer | agent (minúsculas)
      permissions: ["Read", "Write", "Configure", "Admin"]
```

```bash
export TOKEN="TOKEN_LARGO_Y_ALEATORIO"
curl -H "Authorization: Bearer $TOKEN" http://127.0.0.1:8080/api/v1/devices
```

## Variables de entorno

| Variable | Efecto |
|----------|--------|
| `NETWATCH_LISTEN` | Dirección de escucha (por defecto `127.0.0.1:8080`) |
| `NETWATCH_STORAGE_PATH` | Fichero SQLite |
| `NETWATCH_LOG_LEVEL` | `trace` · `debug` · `info` · `warn` · `error` |
| `TELEGRAM_BOT_TOKEN`, `TELEGRAM_CHAT_ID` | Notificaciones/bot de Telegram |
| `TELEGRAM_ALLOWED_USER_IDS` | Quién puede preguntar al bot (números separados por comas) |
| `TELEGRAM_API_BASE_URL` | Opcional: servidor propio de la Bot API (sustituye a `telegram.api_base_url`) |
| `ANTHROPIC_API_KEY` | Opcional: la API de Claude, para el modelo que contesta en el bot (`assistant.enabled`) |
| `NETWATCH_UPSTREAM_TOKEN` | Solo en un agente multi-sitio: su token en el Netwatch central |

Los secretos van siempre por entorno (`.env`, ignorado por git), nunca en el YAML.

## Qué funciona hoy

| Área | Estado |
|------|--------|
| CLI (`config validate`, `monitor ping/tcp`, `discover local`, `topology export`, `inventory drift/export`, `capacity report`, `incident report`, `capture`, `licenses`) | ✅ |
| API REST: `/health`, `/metrics`, `overview` (qué no va bien ahora), `interfaces`, `routes`, `devices`, `hosts`, `checks` (y comprobar algo sin esperar a su turno), `events`, `monitor/ping`, `monitor/tcp`, `topology`, `topology/snapshots`, `topology/diff`, `neighbors`, `inventory/drift`, `incidents` (listar/ver/ack/resolver/cerrar), `silences` (crear/listar/cancelar), `slo`, `snmp/devices`, `snmp/devices/history`, `snmp/interfaces`, `snmp/neighbors`, `snmp/traps`, `vlans`, `traffic/top`, `flows/top`, `flows/findings`, `flows/rules`, `captures` (iniciar/listar/detener/descargar/borrar), `capacity/interfaces`, `capacity/devices`, `capacity/report`, `agents` (registro, latido, ingesta y consulta), `sites/compare`, `incidents/hypotheses` (causas probables: listar y confirmar), `incidents/<id>/report`, `timeline`, `alerts/rules`, `alerts/webhook`, `alerts/received`, `telegram/status`, `telegram/messages`, `telegram/alertmanager` | ✅ |
| Scheduler + checks (ICMP, TCP, DNS, HTTP, TLS, sintéticos) → SQLite → eventos; miden cada fase (DNS, conexión, TLS y TTFB) y validan con SSRF cada dirección a la que conectan, también tras una redirección. DNS: 10 tipos de registro, respuestas esperadas, servidor propio y DNSSEC; TCP: saludo del servidor; TLS: cadena, STARTTLS (SMTP, IMAP, POP3 y FTP) y caducidad, con un incidente que avisa 30, 14 y 7 días antes o los que se digan (`expiry_warning_days`) | ✅ |
| Descubrimiento de interfaces, rutas y vecinos del equipo, drift, anomalías, capacidad, alertas, incidentes, causa raíz | ✅ |
| Windows y macOS: el mismo binario, con lo que cada sistema permite (en Windows no hay VLAN del equipo, capturas ni `SIGHUP`). La CI ejecuta los tests en los dos con cada cambio y, en macOS, también el E2E y el simulacro de backup. Fuera de ella se ha probado en un Windows 10, y en ningún Mac | ✅ Windows, 🟡 macOS ([docs/SETUP.md](docs/SETUP.md#windows-y-macos)) |
| Tendencia de capacidad por interfaz con intervalo de confianza (`/api/v1/capacity/interfaces`) y de CPU/memoria por dispositivo SNMP con histórico (`/api/v1/capacity/devices`, umbrales 80 % y 85 %); un incidente avisa antes de que se agoten (`capacity.warn_within_days`) | ✅ |
| Ranking de tráfico por interfaz (`/api/v1/traffic/top`, desde el histórico SNMP) | ✅ |
| Tráfico por host, conversación, servicio y protocolo con un colector de NetFlow v5/v9 e IPFIX integrado (`flows`, apagado por defecto; solo rol `operator`), y detectores de escaneos de red y de puertos, picos de conexiones y volumen inusual, con regla, umbral, evidencia e incidente que se resuelve solo; probado con `softflowd`, sin sFlow | ✅ ([docs/OPERATIONS.md](docs/OPERATIONS.md#flow-records-netflow-and-ipfix)) |
| Capturas de paquetes bajo demanda con `tcpdump` (`capture`, apagado por defecto; `POST /api/v1/captures`, solo rol `administrator`, o `netwatch capture`): duración y tamaño limitados, una a la vez, solo cabeceras salvo permiso expreso, archivos privados que se borran a las 24 h y registro de quién captura y por qué | ✅ ([docs/OPERATIONS.md](docs/OPERATIONS.md#packet-captures)) |
| Monitorización multi-sitio: agentes que guardan en local y envían resultados, eventos y topología a un Netwatch central por HTTPS (un token por agente, que dice de qué sitio es, un máximo de resultados para cada uno, mTLS opcional, sin pérdidas al reiniciar o si el central no responde) y comparación de latencia y disponibilidad por sitio (`/api/v1/sites/compare`, página «Multi-sitio») | ✅ ([docs/OPERATIONS.md](docs/OPERATIONS.md#multi-site-deployment)) |
| Telegram: avisos de cada incidencia, recordatorio de lo que nadie atiende, resumen diario y otros eventos; bot con botones que dice cómo está cada cosa (incidencias y sus causas, elementos, historial, SLO, anomalías, capacidad, silencios, inventario) y, si se permite, deja reconocer, resolver y silenciar; mensajes desde la web y reenvío opcional del webhook de Alertmanager. En Docker Compose, Alertmanager avisa en el mismo chat si el que se cae es Netwatch. Probado contra una Bot API simulada, no contra la real | ✅ ([docs/TELEGRAM.md](docs/TELEGRAM.md)) |
| Un modelo de Claude contesta en el bot lo que se le pregunta con palabras y explica cada incidencia, con lo que Netwatch sabe y sin poder hacer nada (`assistant.enabled`, apagado: manda el estado de la red a la API de Claude, y cada pregunta cuesta dinero). Probado contra una API simulada, no contra la real | ✅ ([docs/TELEGRAM.md](docs/TELEGRAM.md#preguntar-a-un-modelo)) |
| Silencios de mantenimiento (puntuales y recurrentes: semanales, mensuales por fecha o por enésimo día de la semana, en cualquier zona horaria IANA; selección por entidad, tipo, subred o etiqueta; alertas aplazadas persistentes, aviso de silencios olvidados) | ✅ |
| SLO: disponibilidad, presupuesto de error, burn rate y alertas (`slo.objectives`), percentiles p50/p95/p99 y pérdida/jitter de los checks `icmp` programados (`check_type: icmp`, `count`) | ✅ |
| Métricas de estado (incidentes, silencios, SNMP, SLO) y operativas (reintentos y fallos de escritura, eventos perdidos, notificaciones), 2 dashboards de Grafana y 19 reglas de Prometheus (`promtool check` + tests unitarios de reglas en la CI; cargadas en Prometheus 3.17.0 y Grafana 13.4.0 por `scripts/compose_smoke.sh`) | ✅ |
| Grafana y Prometheus integrados en la interfaz web (dirección automática, estado y detección de marco bloqueado, `/api/v1/observability`) | ✅ |
| Netwatch dice también lo que le pasa a él: la base de datos no acepta nada (en Telegram, y `/health` responde `503`), un job que falla o no da abasto, un agente que deja de dar señales. Lo que no pudo contar de un incidente antes de pararse lo cuenta al volver a arrancar | ✅ |
| Backup/restore de SQLite con verificación + simulacro en CI, también con el binario (la API sirve lo restaurado; RTO medido ≈ 10 s con 342 MB); backup/restore del stack de Compose (`scripts/backup_stack.sh`, `scripts/restore_stack.sh`: snapshot de Prometheus, Grafana, silencios de Alertmanager) con simulacro en `compose_smoke.sh` (RTO 9,2-11,8 s; en la CI, cada semana y cuando cambia algo del stack); cifrado opcional de ambos con GnuPG (`--passphrase-file`) | ✅ |
| Prueba de carga (`scripts/load_test.sh`: 1000 checks y 16 clientes de la API; p99 17.5 ms y RSS máximo 39.3 MB el 2026-12-22) | ✅ |
| Métricas Prometheus (cardinalidad acotada) | ✅ |
| Topología incremental (reconciliación sin duplicados, bajas de lo desaparecido, rutas IPv4 e IPv6, pasarelas de la ruta por defecto vigiladas con ping, dispositivos SNMP y sus enlaces LLDP, vecinos del host por ARP y NDP, dependencias de servicios, estados derivados, `topology_changed` en el historial y en los informes de incidente), comparación entre versiones (`/api/v1/topology/diff`), exportación a Mermaid, DOT y JSON (`netwatch topology export`) y `/api/v1/subnets`, `/api/v1/gateways` | ✅ (LLDP, probado con un agente SNMP simulado, no con un switch real) |
| `/api/v1/vlans`: VLAN 802.1Q de los dispositivos SNMP (Q-BRIDGE-MIB: nombre, puertos, PVID) y del host (por netlink, sin privilegios) | ✅ |
| SNMP v1/v2c/v3: sistema, CPU/memoria (HOST-RESOURCES-MIB o UCD-SNMP-MIB), interfaces, tasas, utilización, histórico de tráfico, VLAN, fabricante, modelo y número de serie, inventario (sitio/tipo/etiquetas), pacing, API y estado up/down (`snmp.targets`); traps v1/v2c/v3 e informs v2c/v3 (`snmp.traps`, `/api/v1/snmp/traps`, sondeo inmediato tras linkDown/linkUp; los v3, autenticados y cifrados, probados con `snmptrap` y `snmpinform` de net-snmp) | ✅ |
| TLS en la API | ✅ HTTPS con rustls en el mismo puerto (`tls.enabled`), TLS 1.2/1.3, mTLS opcional; si el certificado no carga, no arranca (sin vuelta a HTTP) |
| Cambios de configuración sin reiniciar (`SIGHUP`): tokens, nivel de log, límite de peticiones y certificado TLS; lo demás necesita un reinicio, y el log dice qué falta. Con un error en el fichero no cambia nada ([docs/OPERATIONS.md](docs/OPERATIONS.md#changing-the-configuration-without-a-restart)) | ✅ |
| Stack Docker/Compose (límites de CPU/memoria, persistencia tras parar/arrancar, `down -v` limpio, y Alertmanager con su token; validado con `./scripts/compose_smoke.sh` sobre una copia aislada el 2026-12-31) | ✅ |

**Limitaciones:** ICMP usa el binario `ping` del sistema, el bind por defecto es `127.0.0.1:8080`, SSRF bloquea destinos privados/loopback por defecto.

**Verificado el 2026-12-31** (WSL2): `cargo test --locked --all-targets --all-features --no-fail-fast` → 898 tests pasan, 0 fallan, 0 ignorados (en un Windows 10, 767 el 2026-12-25: no tiene todo lo que se prueba); `npm run test:web` → 70 pasan; tests de scripts Python → 73 pasan; `clippy -D warnings`, también del código de Windows y del de macOS, y `fmt` limpios; `./scripts/e2e_smoke.sh` → 97 passed, 0 failed, 0 not implemented; `NETWATCH_BIN=target/release/netwatch ./scripts/backup_restore_drill.sh`, OK; `cargo audit` sin vulnerabilidades (1 aviso permitido: `chrono`, sin mantenimiento) y `cargo deny` ok. En GitHub, ese mismo día, un [ensayo](https://github.com/fel1pe01/netwatch/actions/runs/53039196431) de la CI en Linux, Windows y macOS, con `./scripts/compose_smoke.sh`, la imagen del `Dockerfile` y todo lo que hace una versión menos publicarla. El workflow de release publicó el 2026-12-27 la [0.1.0](https://github.com/fel1pe01/netwatch/releases/tag/v0.1.0): binarios de Linux, Windows y macOS, e imagen para amd64 y arm64, con sus firmas comprobadas después, y la actualización de un stack de la 0.1.0 con datos. Sin verificar: macOS fuera de la CI, la imagen de arm64 en un equipo de ese tipo, y las API reales de Telegram y de Claude. Las cifras caducan: cómo medirlas, en [docs/TESTING.md](docs/TESTING.md#measuring-the-totals).

## Documentación

| Documento | Contenido |
|-----------|-----------|
| [docs/COMMANDS.md](docs/COMMANDS.md) | **Guía rápida de comandos** |
| [docs/SETUP.md](docs/SETUP.md) | Instalación, config, auth, rotación de credenciales |
| [docs/AUTH.md](docs/AUTH.md) | Tokens de API: cómo obtenerlos, roles, uso, rotación |
| [docs/CLI.md](docs/CLI.md) | Referencia del CLI |
| [docs/API.md](docs/API.md) | Referencia de la API REST |
| [docs/WEB.md](docs/WEB.md) | Interfaz web, operaciones y servicios incrustados |
| [docs/CONFIGURATION.md](docs/CONFIGURATION.md) | Todas las opciones de configuración |
| [docs/DOCKER.md](docs/DOCKER.md) | Imagen y Compose |
| [docs/TELEGRAM.md](docs/TELEGRAM.md) | Avisos y bot con botones |
| [docs/OPERATIONS.md](docs/OPERATIONS.md) | Despliegue, backup, troubleshooting |
| [docs/TESTING.md](docs/TESTING.md) · [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md) · [CONTRIBUTING.md](CONTRIBUTING.md) | Tests y contribución |
| [SECURITY.md](SECURITY.md) | Política de seguridad y modelo de amenazas |
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) · [docs/ROADMAP.md](docs/ROADMAP.md) · [docs/IMPLEMENTATION_STATUS.md](docs/IMPLEMENTATION_STATUS.md) | Arquitectura, hoja de ruta y estado por objetivo |

## Validación previa al push

```bash
./scripts/check.sh                    # completa, desde cero (fmt, test, clippy, release, audit, deny, E2E, Docker)
./scripts/check.sh --quick            # fmt, check, test, clippy (resultado INCOMPLETO, código 3)
./scripts/check.sh --skip-docker      # sin Docker (p. ej. WSL sin Docker Desktop)
```

Códigos de salida: `0` apto para push · `1` fallo · `3` validación incompleta. Opciones completas: `./scripts/check.sh --help`.

<details>
<summary>Objetivos estratégicos (16)</summary>

| # | Objetivo | Estado |
|---|----------|--------|
| 1 | Monitorización continua y SLA/SLO | Implementado (disponibilidad, percentiles, pérdida/jitter de checks `icmp`, presupuesto, y alertas de burn rate con umbrales por objetivo; test de un día simulado) |
| 2 | Mapa de topología | Implementado (incremental, pasarelas, dependencias de servicios, vecinos ARP/NDP/LLDP, dispositivos SNMP, comparación de versiones, exports Mermaid/DOT/JSON) |
| 3 | Motor de eventos e incidentes | Implementado (API HTTP: listar, ver, ack, resolver, cerrar; la gravedad sube si el problema empeora) |
| 4 | Stack de observabilidad desplegable | Implementado (validado con `scripts/compose_smoke.sh`; el detalle de cada dispositivo y la topología están en la interfaz web, no en Grafana) |
| 5 | Inventario y SNMP | Implementado (sondeo, traps e informs v1/v2c/v3) |
| 6 | Análisis de tráfico | Implementado (ranking de interfaces por SNMP; consumo por host y servicio y detección de escaneos con NetFlow/IPFIX; capturas PCAP bajo demanda; sin sFlow) |
| 7 | Detección de anomalías | Implementado: picos, desvíos y cambios de patrón en las latencias; reglas por entidad o etiqueta y falsos positivos marcados por un operador (`/api/v1/anomalies`) |
| 8 | Ingeniería profesional (CI/CD, SBOM) | Implementado. La primera versión es la [0.1.0](https://github.com/fel1pe01/netwatch/releases/tag/v0.1.0), del 2026-12-27 |
| 9 | Multi-sitio | Implementado (agentes con cola local que envían a un central, un token por agente y comparación de sitios) |
| 10 | Análisis de causa raíz | Implementado |
| 11 | Auditoría de cambios / drift | Implementado: inventario esperado en la configuración frente a lo descubierto (`inventory`), con informe en JSON o Markdown, aviso e incidente de lo que dura; los cambios aparecen en la cronología de cada incidente |
| 12 | Mantenimiento y silencios | Implementado (puntuales y recurrentes con zona horaria; por entidad, tipo, subred o etiqueta) |
| 13 | Monitorización sintética | Implementado (HTTP, DNS con DNSSEC, TCP, TLS con STARTTLS y aviso antes de que caduque el certificado, e ICMP; latencia por fase medida). Sin OCSP ni política de cifrados, con el motivo en [docs/CONFIGURATION.md](docs/CONFIGURATION.md) |
| 14 | Planificación de capacidad | Implementado: crecimiento con intervalo de confianza, sin confundirlo con un salto de nivel ni con el ritmo de la semana, de las interfaces, la CPU y la memoria de los equipos SNMP (un incidente avisa con días de antelación), y tendencia de las latencias en un informe |
| 15 | Informes de incidentes reproducibles | Implementado (`netwatch incident report`) |
| 16 | Recuperación ante desastres verificada | Implementado: SQLite y el stack completo, con RPO y RTO medidos, y cifrado opcional |

Detalle y criterios de aceptación: [docs/ROADMAP.md](docs/ROADMAP.md) · evidencia por objetivo: [docs/IMPLEMENTATION_STATUS.md](docs/IMPLEMENTATION_STATUS.md).

</details>

<details>
<summary>Seguridad y dependencias</summary>

Vulnerabilidades conocidas resueltas a fecha 2026-10-19 (sqlx 0.8.6, prometheus 0.14, rustls 0.23.46, `yaml_serde` en lugar de `serde_yaml`, etc.). Sin excepciones de vulnerabilidad desde el 2026-12-22 (`.cargo/audit.toml` no ignora nada; `rustls-webpki` 0.103.17 y `webpki-root-certs` 1.0.12 corrigen RUSTSEC-2026-0382/0383). `cargo audit` solo avisa de un crate sin mantenimiento (`chrono`), que `.cargo/deny.toml` ignora con comentario; `rustls-pemfile`, el otro, se quitó el 2026-12-27. Comprobación: `cargo audit` y `cargo deny` (incluidos en `./scripts/check.sh`).

</details>

## Licencia

[MIT](LICENSE-MIT) o [Apache 2.0](LICENSE-APACHE), la que prefieras. Las del código que el programa lleva dentro están en
[THIRD-PARTY-NOTICES.txt](THIRD-PARTY-NOTICES.txt), y `netwatch licenses` las enseña.
