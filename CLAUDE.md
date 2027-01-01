# CLAUDE.md — Netwatch

Agente de monitorización de red en Rust (Tokio + Axum + SQLite/sqlx) para Linux/WSL, Windows y macOS (en
este solo lo ha ejecutado la CI). Un solo binario hace dos cosas. Sin subcomando arranca el servidor: API REST, UI web y `/metrics`. Con subcomandos
funciona como CLI: `config validate`, `discover local`, `monitor ping|tcp`, `topology export`,
`inventory drift|export`, `capacity report`, `incident report`, `capture` y `licenses`.

Este archivo sustituye a `AGENTS.md` para Claude Code. Si se cargan los dos y no coinciden, manda
este: los datos de abajo se comprobaron contra el código el 2026-12-22.

## Reglas que no se negocian

- **Ninguna cifra de memoria.** Totales de tests, checks E2E, hashes y listados se miden y se pega la
  salida literal. Los totales escritos en `docs/` caducan: hay documentos que aún dicen "93 tests" y
  "42 checks".
- **No hay nada terminado sin verificar.** Solo se marca "hecho" lo que está conectado, probado y
  verificado. Lo que no se pudo verificar (Docker, Grafana, Telegram real) se dice explícitamente.
- **Los cambios ajenos no se tocan.** Si el working tree trae cambios que no son tuyos, no los
  formatees, no los commitees y no los descartes: dilo en el informe.

## Comandos

Son los mismos que ejecuta la CI (`.github/workflows/ci.yml`), que pone delante de algunos
`scripts/ci_run.py`: si fallan, dice por qué en la página de la ejecución. Si cambias uno, cambia también
el otro y `scripts/check.sh`.

| Qué | Comando |
|---|---|
| Formato | `cargo fmt --all -- --check` |
| Lint | `cargo clippy --locked --all-targets --all-features -- -D warnings` |
| Tests Rust | `cargo test --locked --all-targets --all-features --no-fail-fast` |
| Doc tests | `cargo test --locked --doc --all-features` |
| Release | `cargo build --locked --release` |
| UI web (Playwright) | `npm run test:web` (la primera vez: `npm ci && npx playwright install --only-shell chromium`) |
| Scripts Python | `python3 -m unittest discover -s tests -p '*_test.py' -v` |
| Backup/restore | `./scripts/backup_restore_drill.sh` (el job e2e lo repite con `NETWATCH_BIN=target/release/netwatch`: arranca el binario sobre la base restaurada) |
| E2E (necesita release) | `./scripts/e2e_smoke.sh` |
| Validación completa | `./scripts/check.sh` (en WSL sin Docker: `--skip-docker`) |

Para medir el total de tests Rust, ejecuta:

```bash
cargo test --locked --all-targets --all-features --no-fail-fast 2>&1 \
  | grep '^test result:' | awk '{p+=$4; f+=$6; i+=$8} END {print "passed="p, "failed="f, "ignored="i}'
```

Detalles de `scripts/check.sh` (ver `--help`):

- Códigos de salida: `0` apto para push, `1` falló algún paso, `2` no pudo empezar (poco disco u otro
  `cargo` en marcha) y `3` sin fallos pero incompleto.
- Con el working tree sucio da `3` salvo con `--allow-dirty`. Los modos `--quick` y `--no-clean` también
  dan `3`.
- Avisa si tu `rustc` no coincide con el `RUST_TOOLCHAIN` fijado en la CI.
- `--skip-docker` no solo deja de construir la imagen: tampoco pasa `promtool`, `actionlint` ni `gitleaks`, y la
  CI sí. Si Docker responde, ejecútalos aparte: `./scripts/check_observability.sh`, `./scripts/check_workflows.sh`
  y `./scripts/check_secrets.sh`.

La CI solo se ejecuta en `main` y en los pull requests. Para verla antes de abrir uno, y con ella el stack de
Compose y un ensayo de la release que no publica nada, empuja la rama también como `rehearsal/<algo>` y bórrala
al terminar.

## Cuándo está terminado

Una tarea de código se cierra cuando pasan fmt, clippy, tests, doc tests y el build release. Según lo
que toques, añade estas comprobaciones:

| Si tocas… | Ejecuta además |
|---|---|
| `web/` | `npm run test:web` (los assets van con `include_str!`, así que hay que recompilar para verlos) |
| `scripts/*.py`, `scripts/release_version.sh`, `scripts/check_secrets.sh`, `.github/workflows/`, `docs/ROADMAP.md`, `Cargo.toml`, `Cargo.lock` o `THIRD-PARTY-NOTICES.txt` | tests de scripts Python |
| CLI, rutas HTTP, métricas o topología | build release y `./scripts/e2e_smoke.sh` |
| `storage.rs`, `migrations/`, `scripts/backup.sh`, `scripts/restore.sh` o `scripts/backup_crypto.sh` | `./scripts/backup_restore_drill.sh` |
| `compose.yaml`, `prometheus/`, `grafana/`, `alertmanager/`, `scripts/backup_stack.sh`, `scripts/restore_stack.sh` o `scripts/backup_crypto.sh` | `./scripts/compose_smoke.sh` (necesita Docker; en la CI, el workflow `Stack`: en los pull requests que los tocan y cada semana) y, si es uno de los scripts o está en `alertmanager/`, los tests de scripts Python |
| `compose.yaml`, `prometheus/` o `alertmanager/` | `./scripts/check_observability.sh` (necesita Docker) |
| `.gitleaks.toml` o `scripts/check_secrets.sh` | `./scripts/check_secrets.sh` (necesita Docker). La CI lo pasa siempre: un secreto de prueba nuevo hay que añadirlo ahí, con su motivo |
| `.github/workflows/` | `./scripts/check_workflows.sh` (necesita Docker) |
| `Dockerfile` | `docker build --pull -t netwatch:check .` (necesita Docker) y los tests de scripts Python |

Antes de un push, ejecuta `./scripts/check.sh` completo.

## Herramientas de Claude Code

Están en `.claude/`; `.claude/README.md` explica cada una y lo que cuesta. Lo que se evaluó, lo que se descartó y cómo
se reparte una auditoría entre subagentes, en `docs/CLAUDE_CODE_TOOLING.md`.

- **Al terminar un cambio:** skill `verify-change`. Dice qué exige la tabla de arriba para los archivos
  tocados, lo ejecuta y prepara el informe de cierre. Antes de un push sigue haciendo falta
  `./scripts/check.sh` completo.
- **Antes de escribir una migración:** skill `new-migration`.
- **Antes del commit, con el código ya compilando:** lanza una vez, en paralelo, los subagentes que
  correspondan. Comprueba cada hallazgo en el código antes de corregirlo. No hacen falta para
  documentación, para tests sueltos ni para cambios de pocas líneas sin riesgo.

| Si cambias… | Subagente |
|---|---|
| El comportamiento de `src/` | `rust-reviewer` |
| API y roles, SSRF, decodificadores de red, multi-sitio, capturas, secretos o `web/` | `security-reviewer` |
| `migrations/` o consultas SQL | `sqlite-reviewer` |
| Lo que hace o enseña `web/` | `web-reviewer` |

El plugin `/claude-security` hace un análisis completo del repositorio. Tarda y gasta mucho: solo si se pide.

## Mapa del código (`src/`)

- **Entrada:** `main.rs` contiene la CLI (clap), el cableado del servidor, el registro de jobs y el
  drenado al recibir SIGTERM. `config.rs` define la configuración, `logging.rs` el log, `reload.rs` lo
  que cambia con SIGHUP y `lib.rs` hace los re-exports. `command.rs` ejecuta los comandos del sistema
  (`ping` y, en macOS y Windows, los que enseñan la red): sin shell, con límite de tiempo y de tamaño.
- **API:** `api.rs` tiene el router Axum, todos los `/api/v1/*` y sirve `web/` en `/` y `/ui/*`.
  Alrededor están `auth.rs` (Bearer, roles `administrator`/`operator`/`viewer` y `agent`, que solo puede
  enviar al colector multi-sitio), `rate_limit.rs` y `tls.rs`.
- **Persistencia:** `storage.rs` (SQLite, `CheckResultWriter` y `MIGRATOR = sqlx::migrate!`) y los
  `*_store.rs`. `retention.rs` borra lo antiguo y sabe qué tablas crecen: una nueva se apunta ahí, o falla un
  test. `storage_watch.rs` avisa en el chat y en `/health` cuando la base no acepta nada: ninguna incidencia
  podría decirlo.
- **Jobs:** `scheduler.rs` los ejecuta. Un job devuelve su error (no lo registra y sigue): tras
  `scheduler.consecutive_failures_threshold` fallos seguidos se abre un incidente del job. El que mide algo de
  la red se registra con `add_check`, que lo separa de los demás: a la vez, mediría sobre todo esta máquina.
- **Checks:** el ciclo es `scheduler.rs` → `monitoring_jobs.rs` → `monitoring/` (ICMP, TCP, DNS, HTTP y
  TLS; HTTP/HTTPS y TLS miden además cada fase). Todo resultado, también el de SNMP, pasa por
  `check_recorder.rs`: lo cuenta en las métricas, guarda la fila y emite el evento cuando `state_tracker.rs`
  (histéresis: caído tras N fallos, recuperado tras M éxitos) dice que cambia el estado. Nadie más filtra esa
  decisión. `certificates.rs` avisa antes de que caduque el certificado de un check `tls`
  (`expiry_warning_days`), que sigue pasando. `check_now.rs` comprueba algo cuando lo pide un operador, con los
  mismos jobs y sin esperar a su turno.
- **Eventos e incidentes:** `events.rs` (EventBus broadcast) → `event_recorder.rs` (persiste los
  eventos) → `incidents.rs`, que correlaciona con las aristas de topología (`topology::Dependencies`):
  la alerta que explica una caída de la que depende la entidad se guarda en `deferred_alerts`, como
  las silenciadas, y se vuelve a mirar cada 5 s. No se descarta: `CheckFailed` solo se emite una vez
  por caída. `unwatched.rs` termina, al arrancar, las alertas de lo que ya no está en la configuración, y
  las de una puerta de enlace que ha dejado de serlo; su `Checked` dice qué se comprueba ahora, y lo demás
  no lo juzga nadie aunque queden sus resultados.
  `root_cause.rs` deduce las causas probables de los checks guardados y la topología (agrupa lo que
  falla a la vez por lo que tiene en común), `timeline.rs` junta lo ocurrido en una lista e
  `incident_report.rs` genera los informes de incidente; sus rutas están en `incident_api.rs`.
- **Alertas y avisos:** `alerts.rs` (8 tipos de regla), `silences.rs`, `slo.rs`, `notifications.rs`
  (cola y reintentos) y `alertmanager.rs` (webhook).
- **Telegram:** `telegram_config.rs` (credenciales solo por entorno), `telegram_api.rs` (cliente de la
  Bot API), `telegram_text.rs` (HTML válido que cabe, y horas locales) y `telegram_bot/`: `mod.rs`
  escucha y decide a quién atiende, `buttons.rs` es lo que pide cada botón (64 bytes), `screens.rs` y
  `reports.rs` lo que enseña, `actions.rs` lo que hace (`telegram_bot.actions_enabled`) y `digest.rs` lo
  que cuenta sin que le pregunten. Lo lee todo el chat: solo puede enseñar lo que vería un `viewer`.
  `overview.rs` dice cómo está todo de un vistazo. `assistant.rs` (`assistant.enabled`) le pregunta a un
  modelo de Claude, con el SDK `anthropic`, lo que alguien escribe con sus palabras; `briefing.rs` es lo
  que se le cuenta: lo de las pantallas, sin nombres de personas. El modelo no tiene herramientas.
- **SNMP y capacidad:** `snmp.rs`, `snmp_jobs.rs`, `snmp_store.rs`, `snmp_traps.rs` (receptor de traps e
  informs v1, v2c y v3), `traffic.rs`,
  `capacity_interfaces.rs` (el modelo: crecimiento semana a semana, saltos), `capacity_devices.rs`,
  `capacity_planning.rs` (informe de latencias) y `capacity_watch.rs` (el job que avisa antes de que
  algo se agote).
- **Anomalías:** `anomaly.rs` compara las latencias con lo habitual (`detect` es pura) y guarda cada anomalía
  en `anomalies` desde que empieza hasta que acaba. Lo que un operador marca como falso positivo no se
  vuelve a anunciar en 30 días. Sus rutas están en `incident_api.rs`.
- **Tráfico (NetFlow/IPFIX):** `netflow.rs` decodifica v5, v9 e IPFIX. `flows.rs` es el colector UDP
  (`flows.enabled`): suma por conversación, guarda cubos de 5 minutos en `flow_stats` y sirve
  `/api/v1/flows/*`, solo para `operator`. `flow_rules.rs` tiene los detectores (escaneos, picos y
  volumen), cuyos hallazgos (`flow_findings`) abren y resuelven incidentes. Los eventos y los
  incidentes los lee un `viewer`: no deben llevar conversaciones.
- **Capturas de paquetes:** `capture.rs` ejecuta el `tcpdump` del sistema para `netwatch capture` y
  `/api/v1/captures` (`capture.enabled`, solo `administrator`). Recorta cada paquete tras sus cabeceras,
  limita y borra los archivos, y deja una fila en `captures`. El evento `packet_capture` no lleva el
  filtro ni el motivo, porque lo lee un `viewer`.
- **Multi-sitio:** `upstream.rs` es el lado del agente (`upstream.enabled`): cola `upstream_outbox`,
  que se escribe en la misma transacción que el resultado o el evento, y reenvío al central.
  `multisite.rs` es el central (`collector.enabled`): contrato, tablas `agents` y `remote_*`, y
  comparación de sitios. Los resultados remotos no abren incidentes en el central; que un agente deje
  de dar señales, sí (`agent_watch.rs`).
- **Red:** `discovery/`, con lo común en `interfaces.rs`, `routing.rs`, `neighbors.rs` y `vlans.rs`, y lo
  de cada sistema aparte: `linux/` lee `/sys/class/net`, `/proc/net/route` y `/proc/net/ipv6_route`, y las
  VLAN y los vecinos por netlink; `macos.rs` y `windows.rs` entienden lo que escriben sus comandos, y sus
  analizadores se compilan y se prueban en todos. Además, `inventory.rs` (sección `inventory`: lo que debería haber), `drift.rs` (lo compara con lo que hay,
  avisa de lo que dura y nunca pone una MAC en un evento) y `ssrf.rs`. El grafo está en `topology*.rs`: `topology.rs` (modelo,
  exportación a Mermaid, DOT o JSON y `Dependencies`), `topology_builder.rs` (lo de este host y la
  reconciliación), `topology_neighbors.rs` (lo que aportan otros: dispositivos SNMP, enlaces LLDP y
  vecinos), `topology_store.rs` y `topology_api.rs`. `neighbor_store.rs` guarda los vecinos ARP y NDP.
  Las MAC solo las ven `operator` y `administrator` (`mac.rs` las reconoce también dentro de un nombre o
  de una IPv6), así que ningún evento ni ningún id puede llevarlas.
- **Métricas:** `metrics.rs`, `monitoring/metrics.rs`, `state_metrics.rs` (gauges calculados a partir
  de la BD) y `observability.rs` (enlaces de Grafana y Prometheus para la UI).
- **VLANs:** desde el 2026-12-23, `/api/v1/vlans` agrupa por id las VLAN de los dispositivos SNMP
  (Q-BRIDGE-MIB, tabla `snmp_vlans`) y las interfaces VLAN del host (netlink, sin ser root). La
  tabla `vlans` de la migración inicial es un resto sin uso. `/subnets` y `/gateways` sirven datos
  reales desde el 2026-12-22.

Los tests de integración están en `tests/*.rs`, la UI se prueba con `tests/web_ui.test.cjs` y los
scripts con `tests/*_test.py`. Los tests del bot usan el Telegram simulado de
`tests/support/telegram.rs`, y la API de Claude simulada de su SDK. SNMP se prueba contra un agente `async-snmp` en proceso, sin simulador
externo.

## Reglas de código

- Nada de `unwrap()` ni `expect()` fuera de los tests. La única excepción es el registro estático de
  métricas con `Lazy`. Usa `thiserror` en la librería y `anyhow` en el binario.
- Los logs van con `tracing`. `println!` solo se usa para la salida de comandos CLI.
- La cardinalidad de las métricas está acotada. En las métricas de health check la única etiqueta es
  `protocol`: nada de IPs, hosts, targets ni ids. Lo vigilan `tests/metrics_cardinality_test.rs` y
  `tests/observability_assets_tests.rs`; este último comprueba que dashboards y reglas solo usan
  métricas exportadas.
- Todo tráfico saliente (HTTP, DNS, TCP, TLS y SNMP) pasa por `SsrfPolicy`.
- Toda entrada de red, SNMP o configuración se trata como no fiable: valida, limita tamaños y pon
  timeouts.
- Las migraciones son append-only: nunca edites una ya aplicada, añade un archivo nuevo en
  `migrations/`.
- Toda dependencia nueva se justifica y se comprueba que no sea redundante. `cargo deny` vigila
  licencias, bans y fuentes, y las excepciones de advisories van en `.cargo/audit.toml` con su
  justificación. Si cambian los crates que lleva el programa, `scripts/third_party_notices.py` vuelve a
  escribir `THIRD-PARTY-NOTICES.txt`, con sus licencias, que es lo que enseña `netwatch licenses`.
- Un cambio de API o de configuración lleva tests y actualiza `docs/API.md`, `docs/CONFIGURATION.md`,
  `config.example.yaml` y la tabla de estado del `README.md`.

## Configuración y entorno (verificado en el código)

- **Sin `--config` no se lee ningún YAML.** El binario usa `Config::default()` (más los overrides de entorno) y no busca `config.yaml`
  ni `netwatch.yaml`. Arranca siempre con `./target/release/netwatch --config config.yaml`.
  `config.yaml` es local y está en `.gitignore`; la plantilla es `config.example.yaml`.
- **`NETWATCH_STORAGE_PATH`, `NETWATCH_LOG_LEVEL` y `NETWATCH_LISTEN` se aplican con y sin `--config`**
  (`Config::apply_env_overrides`; sin `--config`, sobre los valores por defecto). Hasta el 2026-12-22
  solo se aplicaban con `--config`.
- `.env` se carga siempre al arrancar (`config::load_env_file`, con dotenvy, buscándolo desde el
  directorio de trabajo hacia arriba). Si una variable ya está en el entorno del proceso, gana esa.
- SIGHUP vuelve a leer el YAML y el `.env`, y aplica `logging`, `auth`, `rate_limit` y el certificado de
  `tls` (`src/reload.rs`). Lo demás necesita reiniciar. Toda validación de arranque va en
  `Config::validate`, que también usan `netwatch config validate` y la recarga: si algo falla, no cambia
  nada. Lo que vale pero seguramente no es lo que se quería (una opción que no existe, por ejemplo) solo
  avisa: va en `ConfigFile::warnings`.
- `${VAR}` y `${VAR:-default}` se expanden en todo el texto del YAML, comentarios incluidos: un
  `"${X}"` comentado y sin valor por defecto hace fallar el arranque si `X` no existe.
- El bind por defecto es `127.0.0.1:8080`. Dentro del contenedor, `compose.yaml` lo cambia a
  `0.0.0.0:8080`.
- Sin autenticación solo quedan los `auth.public_paths` (por defecto `/health` y `/metrics`), que se
  comparan por prefijo, y la página web, que sin la API no enseña nada.
- TLS en la API: con `tls.enabled` el mismo puerto sirve HTTPS (`src/server.rs`, rustls) y
  mTLS opcional. Si el certificado o la clave no cargan, el servidor no arranca (fail-closed,
  sin vuelta a HTTP). La PKI de tests está en `tests/fixtures/tls/`.
- Las migraciones van embebidas en el binario: `build.rs` recompila cuando cambia `migrations/`. El
  binario funciona desde cualquier directorio.
- Los secretos se pasan solo por entorno o `.env`. Las credenciales de Telegram y la de la API de Claude
  (`ANTHROPIC_API_KEY`) nunca salen del YAML.
  Los tokens de API se gestionan con `./scripts/api_token.py` (ver `docs/AUTH.md`).

## Trampas conocidas

- SSRF bloquea por defecto los destinos privados y loopback. Para checks a `10.x`, `192.168.x` o
  `127.0.0.1` hace falta `allow_loopback: true` o `allowed_cidrs`.
- ICMP usa el binario `ping` del sistema (paquete `iputils-ping`), sin fallback a raw sockets.
- El E2E falla si el puerto 8080 está ocupado (por ejemplo, por otro netwatch o por `web_demo.sh`).
- Los tests esperan a lo que comprueban, con margen de sobra: pasan con un disco tres veces más lento que
  el del Windows de la CI y con dos núcleos. Uno que falla a veces no es ruido: hay que arreglarlo
  (`docs/TESTING.md`, «A test that fails only in the CI»). En uno nuevo no esperes con un `sleep` fijo ni
  con un límite justo: cierra el escritor y espera su `JoinHandle`, o pregunta cada poco hasta un minuto; si
  solo hay temporizadores, `#[tokio::test(start_paused = true)]`. Conserva el `TempDir` de la base mientras
  alguien la use (si se borra antes, la API responde 503 en cuanto abre otra conexión).
  `scripts/known-failures.txt` solo etiqueta los fallos; los tests siguen ejecutándose.
- Para ver Grafana embebido en la UI hace falta `GF_SECURITY_ALLOW_EMBEDDING=true`. Un contenedor
  creado antes de ese ajuste mantiene `X-Frame-Options: deny` hasta que se recrea.
- El SDK `anthropic` activa `preserve_order` en `serde_json` para todo el binario: un `Value` conserva el
  orden en que llegan las claves, y las de un `HashMap` llegan en uno distinto cada vez. Un campo `HashMap`
  que se serializa lleva `serialize_with = "crate::json::sorted"`, y un hash de JSON sale de
  `json::sha256`.
- El modo WAL de SQLite genera `netwatch.sqlite-wal` y `-shm`.
- **Windows y macOS:** lo que solo existe en un sistema va detrás de `cfg`, y sus tests también
  (`capture_tests.rs` y `reload_tests.rs` son de Unix). Un `clippy` en Linux no ve el código de los otros:
  cómo comprobarlo desde aquí, en `docs/TESTING.md`; en la CI lo hace el job `systems`. En Windows, un
  puerto cerrado tarda unos dos segundos en rechazar la conexión, y dentro de unas comillas dobles de YAML
  las rutas van con `/`. En los dos, que un programa escuche en todas las direcciones no impide que otro tome
  el mismo puerto en una sola y se lleve sus conexiones: por eso existe `server::bind`. Un puerto con `bind` y
  sin `listen` rechaza las conexiones en Linux, pero en macOS no contesta: un test que necesite uno cerrado usa
  el 1 de `127.0.0.1`. Los scripts tienen que valer para el bash 3.2 y las herramientas BSD de macOS (sin
  `mapfile`, `timeout`, `realpath` ni `stat -c`).

## Archivos que no debes tomar como referencia

- **Restos del proyecto antiguo:** `lib.rs` de la raíz (ignorado, no es el crate), `replace.md`,
  `rustup.sh`, `fix_main.py`, `test_api.sh`, `Dockerfile.backup`, `netwatch.yaml` (plantilla vieja; la
  vigente es `config.example.yaml`), `test-config.yaml`, `tmp_sqlx/`, `backups/` y los
  `netwatch.sqlite*` de la raíz.
- **Documentos históricos con cifras viejas:** `AUDIT_REPORT.md`, `docs/CHANGES_MADE.md`,
  `docs/audits/`, `docs/checkpoints/`, `docs/ARCHITECTURE_AND_FUNCTIONAL_TESTS.md` y las secciones A a O
  de `AUDIT_FINAL_REPORT.md` (la P dice cómo está ahora).
- **Documentos vigentes:** `README.md`, `docs/COMMANDS.md`, `docs/CONFIGURATION.md`, `docs/API.md`,
  `docs/AUTH.md`, `docs/TESTING.md`, `docs/OPERATIONS.md`, `docs/ARCHITECTURE.md` y, por objetivo,
  `docs/IMPLEMENTATION_STATUS.md` y `docs/ROADMAP.md`.

## Flujo de trabajo

1. Al empezar una tarea de código, ejecuta `cargo clean`. Repítelo si los resultados de build o tests
   parecen raros.
2. Lee antes de editar y comprueba tus suposiciones con `rg`.
3. Haz cambios pequeños, con un tema lógico por commit. Los mensajes van en inglés y en imperativo, con
   el formato `tipo(ámbito): asunto` (`feat`, `fix`, `docs`, `test`, `chore`), y el cuerpo explica el
   porqué.
4. Cada cambio de comportamiento lleva sus tests, y cada test usa su propia BD en
   `tempfile::tempdir()`.
5. Actualiza `docs/`, `README.md` y `AUDIT_FINAL_REPORT.md` cuando cambie el estado real.
6. Nunca commitees `.env`, `config.yaml` ni `netwatch.sqlite*`.

## Informe de cierre

- Constrúyelo pegando la salida **literal** de `git show --stat HEAD`, de `ls tests/` y del total de
  tests medido en esta sesión.
- No menciones archivos, tests ni cifras que no aparezcan en esa salida. Si un archivo o endpoint no
  existe, dilo.
- No escribas de memoria hashes, totales ni listados.
- No des por cerrado un sub-paso con `git status --short` no vacío. Si lo que queda son cambios ajenos,
  dilo en lugar de commitearlos.
