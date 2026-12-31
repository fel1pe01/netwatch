# Herramientas de Claude Code para Netwatch

Qué se usa para desarrollar Netwatch con Claude Code, qué se ha descartado y por qué, y cómo se reparte el
trabajo entre subagentes. Revisado el 2026-12-31 con Claude Code 2.1.358.

Lo que se carga al abrir el repositorio, lo que cuesta y cómo instalarlo en otra máquina está en
[.claude/README.md](../.claude/README.md). «Comprobada» quiere decir que se ejecutó en una de estas revisiones; lo
que no se pudo comprobar lo dice.

## Decisiones

### Lo que ya había

| Recurso | Procedencia | Utilidad | Compatibilidad | Decisión |
|---|---|---|---|---|
| Subagentes `rust-reviewer`, `security-reviewer` y `sqlite-reviewer` | `.claude/agents/`, reescritos a partir de ECC | Revisan un cambio antes del commit con las reglas de Netwatch | Comprobada: revisaron el repositorio entero | Se conservan |
| Skills `verify-change` y `new-migration` | `.claude/skills/`, reescritas a partir de ECC | Qué ejecutar según lo que se ha tocado; cómo escribir una migración sin perder datos | Comprobada | Se conservan |
| Plugin `security-guidance` 2.0.27 | Anthropic | Avisa al editar código peligroso y busca claves en cada commit | Activo | Se conserva |
| Plugin `claude-security` 0.13.1 | Anthropic | Análisis de seguridad del repositorio entero | Activo. No se ha lanzado ningún análisis | Se conserva, solo cuando se pide |
| Plugin `rust-analyzer-lsp` 1.0.0 | Anthropic | Dónde se define algo y quién lo usa | Comprobada: responde cuando acaba de indexar | Se conserva |
| Subagentes `Explore`, `Plan` y `general-purpose` | Incluidos en Claude Code | Buscar, diseñar e investigar sin llenar el contexto de la sesión principal | Comprobada: `Plan` y `general-purpose` | Se usan sin copiarlos al proyecto |
| Skills `/code-review`, `/simplify`, `/security-review` y `claude-api` | Incluidas en Claude Code | Otra revisión de un diff; la referencia de la API para `src/assistant.rs` | Disponibles | Se usan cuando toca |
| Servidores MCP | El proyecto no tiene | Dar a Claude acceso a otros sistemas | No aplica | No se añade ninguno: `cargo`, `git`, Playwright y las APIs simuladas de los tests cubren lo que hace falta, y cada servidor suma permisos y contexto |
| Hooks, reglas y comandos propios | El proyecto no tiene | Automatizar avisos y órdenes | No aplica | No se añaden: un test falla para todos, también para quien no usa Claude Code, y no retrasa cada edición |

### Lo que se añade

| Recurso | Procedencia | Utilidad | Compatibilidad | Decisión |
|---|---|---|---|---|
| Subagente [`web-reviewer`](#web-reviewer) | `.claude/agents/`, reescrito a partir de `click-path-audit`, `a11y-architect` y `make-interfaces-feel-better`, de ECC | Revisa `web/`, de lo que nadie miraba el comportamiento | Comprobada: se carga con su nombre, y ha revisado la página en nueve rondas | Se incorpora |
| [`axe-core`](#accesibilidad-con-axe-core) 4.14.1 | npm, de Deque (MPL-2.0) | Mide la accesibilidad de cada página | Comprobada | Se incorpora, solo para los tests |
| [Lista de migraciones](#lista-de-migraciones) | Propia | Impide editar una migración que ya está aplicada en alguna base | Comprobada | Se incorpora |
| [`cargo-llvm-cov`](#cobertura-con-cargo-llvm-cov) 0.9.4 | crates.io (Apache-2.0 o MIT) | Qué código no ejecuta ningún test | Comprobada | En la máquina de quien lo necesite. Ni en el proyecto ni en la CI |
| [Reparto del trabajo](#cómo-se-reparte-el-trabajo) | Ideas de `parallel-execution-optimizer` y `orch-review`, de ECC | Que varios subagentes trabajen a la vez sin pisarse ni repetirse | Comprobada en esta revisión | Se incorpora como método. No instala nada |

### Lo que no se usa de ECC

[ECC](https://github.com/affaan-m/ECC) es una colección para Claude Code y otros asistentes (MIT, © 2026 Affaan
Mustafa). Se miró la versión 2.2.3, commit `1ac9ecb`. Nada de su código se ha ejecutado ni copiado.

| Recurso | Procedencia | Utilidad | Compatibilidad | Decisión |
|---|---|---|---|---|
| ECC entero | Plugin o `install.sh` | Todo a la vez | Mala: 72 agentes, 329 skills, 99 comandos, 122 archivos de reglas y 32 hooks, casi todo para otros lenguajes. Solo las descripciones ocupan unos 33.000 tokens (caracteres entre 4), y Claude Code recorta la lista de skills cuando pasa del 1 % del contexto | No se instala |
| Hooks | `hooks/hooks.json` | Proteger la configuración, dar formato, recordar que se compacte | Mala: actúan en casi todas las herramientas, y `gateguard-fact-force.js` deniega la primera edición de cada archivo | No |
| `config-protection.js` | `scripts/hooks/` | Que no se afloje el linter para que pase | No conoce ningún archivo de Rust. Aquí las reglas de clippy van en la orden de la CI | No |
| `rust-patterns` y `rules/rust` | `skills/`, `rules/` | Estilo de Rust | Mala: dan por buenos `expect()` y `panic!` fuera de los tests, y proponen repositorios con traits y `mockall` | No |
| `rust-testing` | `skills/` | Cobertura, mocks y proptest | Parcial: proptest no añadiría nada a `src/netflow.rs`, cuyos tests ya cortan tres datagramas reales por cada longitud y cambian cada byte | Solo la idea de medir la cobertura |
| `rust-build-resolver` | `agents/` | Arreglar errores de compilación | Repite lo que dicen el compilador y `rust-analyzer` | No |
| `rust-reviewer`, `silent-failure-hunter`, `security-reviewer`, `database-reviewer`, `verification-loop` y `database-migrations` | `agents/`, `skills/` | Revisar, verificar y migrar | Parcial: los de bases de datos no cubren SQLite | Son el punto de partida de los de `.claude/` |
| `planner`, `architect`, `code-architect` | `agents/` | Diseñar | Genéricos | No: está `Plan` |
| `tdd-guide`, `tdd-workflow`, `pr-test-analyzer` | `agents/`, `skills/` | Escribir los tests primero y revisarlos | `npm test` y un 80 % de cobertura como meta | No: `CLAUDE.md` pide un test por cambio y `rust-reviewer` lo comprueba |
| `refactor-cleaner`, `doc-updater` | `agents/` | Quitar código muerto, generar mapas del código | Mala: usan `knip`, `ts-prune` y el compilador de TypeScript | No |
| `orch-*` | `skills/`, `commands/` | Encadenar subagentes por fases | Paran dos veces a pedir permiso | Solo el método: contrastar cada hallazgo antes de aceptarlo |
| `e2e-testing`, `e2e-runner` | `skills/`, `agents/` | Playwright con un objeto por página | Pensadas para suites grandes en TypeScript. Aquí es un archivo con un servidor simulado | No |
| `accessibility`, `frontend-a11y` | `skills/` | Accesibilidad en React, iOS y Android | Parcial | Solo los criterios, en `web-reviewer`. Lo que se puede medir lo mide `axe-core` |
| `performance-optimizer`, `benchmark`, `dashboard-builder` | `agents/`, `skills/` | Rendimiento de webs; dashboards | Mala: React, Node y el navegador | No: `scripts/load_test.sh` mide el binario, y `tests/observability_assets_tests.rs` vigila los dashboards |
| `network-*`, `homelab-*` | `agents/`, `skills/` | Diagnosticar y montar redes | Sirven a quien administra una red, no a quien desarrolla Netwatch | No |
| `continuous-learning`, `strategic-compact`, `context-budget` | `skills/` | Recordar entre sesiones, vigilar el contexto | Repiten la memoria, la compactación y `/context` de Claude Code | No |
| `living-docs-governance`, `docs-governance` | `skills/` | Que la documentación no se contradiga | Parcial: aquí ya lo vigilan `tests/roadmap_test.py` y `tests/claude_config_test.py` | Solo la idea de que cada dato tenga un único sitio |
| `skill-comply` | `skills/` | Medir si Claude sigue unas instrucciones | Lanza sesiones aparte, que gastan | No |
| `mcp-dependency-review`, `config-gc` | `skills/` | Revisar servidores MCP, limpiar `~/.claude` | No aplica: el proyecto no tiene servidores, y la configuración personal no es suya | No |
| El resto | — | Otros lenguajes, negocio, contenidos | No aplica | No |

### Otras herramientas

| Recurso | Procedencia | Utilidad | Compatibilidad | Decisión |
|---|---|---|---|---|
| `cargo-nextest` | crates.io | Ejecutar los tests más deprisa | Buena, pero habría dos formas de contar los tests | No: la CI y los documentos usan `cargo test` |
| `cargo-mutants` | crates.io | Qué errores no detectaría ningún test | Vuelve a compilar y repite la suite con cada cambio | No de forma general. Puede valer para un módulo suelto |
| `shellcheck` 0.11.0 | GPL-3.0 | Errores en los scripts de bash | Comprobada: ningún error ni aviso en `scripts/`, 31 notas de estilo | No. La CI ya lo pasa a los scripts de los workflows con `actionlint` |
| Playwright MCP | Microsoft | Que Claude maneje un navegador | Buena | No: `SHOTS=…` deja una imagen de cada página ([cómo](WEB.md#pruebas-de-la-interfaz)) |
| `gh` | GitHub | Abrir pull requests y leer los registros de la CI | Necesita iniciar sesión | [A mano](#lo-que-hay-que-hacer-a-mano) |

## Qué ayuda en cada fase

| Fase | Herramientas |
|---|---|
| Entender el código | El mapa de `CLAUDE.md`; `Explore` para buscar en muchos archivos; `rust-analyzer` para definiciones y usos |
| Diseñar | `Plan`, con [ARCHITECTURE.md](ARCHITECTURE.md) y [ROADMAP.md](ROADMAP.md) |
| Escribir Rust | `rust-analyzer` y `security-guidance`, que avisan al editar; `claude-api` si es `src/assistant.rs` |
| Cambiar el esquema | `new-migration` antes; `sqlite-reviewer` después |
| Cambiar la web | `npm run test:web`, las imágenes de `SHOTS=…` y `web-reviewer` |
| Probar | `verify-change`; `cargo llvm-cov` para saber qué no se prueba |
| Revisar | Los revisores que correspondan, a la vez, [hasta que solo queden detalles](#revisar-lo-corregido); `/code-review` para un pull request |
| Seguridad | `security-reviewer`, `cargo deny`, `cargo audit` y `scripts/check_secrets.sh`; `/claude-security` si se pide |
| Rendimiento | `scripts/load_test.sh` |
| Documentar | Los tests de scripts, que fallan si se cita algo que ya no existe |
| Publicar | `scripts/check.sh`, una rama `rehearsal/*` y [CONTRIBUTING.md](../CONTRIBUTING.md#releases) |
| Mantener | Dependabot, cada mes; [este documento](#cómo-se-mantiene-este-documento) |

## Lo que se ha añadido

### `web-reviewer`

- **Qué hace:** revisa los cambios de `web/`. Sigue cada botón hasta el estado en que queda la página, y busca
  fallos que parecen «sin datos», respuestas que llegan tarde, trabajo que se lleva la consulta automática y
  barreras de teclado o de lectura.
- **Qué problema resuelve:** de `web/` solo se revisaba la seguridad. Con sus instrucciones, la primera auditoría
  de la interfaz dio 10 hallazgos de comportamiento.
- **Qué mejora:** los fallos de la pantalla se ven antes del commit y no durante una avería.
- **Dependencias:** ninguna.
- **Configuración:** `.claude/agents/web-reviewer.md`. Modelo Sonnet, sin herramientas de edición.
- **Uso:** lo pide `CLAUDE.md` al cambiar `web/`. A mano: «revisa este cambio con web-reviewer».
- **Riesgos y límites:** lee código e imágenes, no maneja el navegador, así que cada hallazgo hay que reproducirlo.
  Como cualquier subagente nuevo, solo se carga al empezar una sesión.

### Accesibilidad con axe-core

- **Qué hace:** dos tests de `tests/web_ui.test.cjs` abren todas las páginas del menú, a 1440 y a 390 píxeles de
  ancho, y fallan si hay poco contraste, un control sin nombre, una tabla sin cabecera, una zona a la que no
  llega el teclado o una página más ancha que la pantalla.
- **Qué problema resuelve:** nada lo comprobaba. Al añadirlo encontró 31 casos entre los dos tamaños: los botones
  principales tenían un contraste de 3,3 (el mínimo es 4,5), y a varias tablas largas no se llegaba sin ratón.
- **Qué mejora:** una página nueva se comprueba sola, porque las lee del menú.
- **Dependencias:** `axe-core` 4.14.1, con la versión fija en `package.json`. No va en el binario.
- **Configuración:** ninguna.
- **Uso:** `npm run test:web`. Con `SHOTS=<directorio>` deja además una imagen de cada página.
- **Riesgos y límites:** solo ve lo que se puede medir. Que un texto se entienda o que el foco no se pierda lo
  mira `web-reviewer`. Dependabot propondrá versiones nuevas, que pueden traer reglas nuevas y fallar.

### Lista de migraciones

- **Qué hace:** `tests/fixtures/migrations.sha384` tiene el hash de cada archivo de `migrations/`, y un test de
  `tests/persistence_tests.rs` lo compara con el que sqlx guarda en la base.
- **Qué problema resuelve:** quien edita una migración ya aplicada no nota nada, porque sus tests crean la base de
  cero. El fallo lo ve quien actualiza: netwatch no arranca.
- **Qué mejora:** la regla de que las migraciones no se editan deja de depender de la memoria.
- **Dependencias:** ninguna.
- **Configuración:** la lista, en el formato de `sha384sum`.
- **Uso:** al añadir una migración, el test dice la orden que añade su línea.
- **Riesgos y límites:** alguien puede cambiar también la línea. En la revisión se ve: una migración nueva añade una
  línea, y una editada cambia otra.

### Cobertura con cargo-llvm-cov

- **Qué hace:** ejecuta los tests de Rust y dice qué líneas no ha ejecutado ninguno.
- **Qué problema resuelve:** había que adivinar qué partes no se prueban.
- **Qué mejora:** dice dónde mirar. El 2026-12-28, el 94,1 % de las líneas; lo menos cubierto, `src/server.rs`
  (75,6 %), `src/main.rs` (76,2 %) y `src/snmp_jobs.rs` (78,4 %).
- **Dependencias:** `rustup component add llvm-tools` y
  `cargo install cargo-llvm-cov --locked --version 0.9.4`. En la máquina, no en el proyecto.
- **Configuración:** ninguna.
- **Uso:** `cargo llvm-cov --locked --all-targets --all-features --summary-only`; con `--html`, línea a línea.
- **Riesgos y límites:** compila todo aparte, en `target/llvm-cov-target`. Cuenta líneas ejecutadas, no
  comprobadas, así que no se usa como meta ni en la CI.

## Cómo se reparte el trabajo

Para una auditoría, o para un cambio que toca partes que no dependen entre sí. En un cambio pequeño o cuyos pasos
van uno detrás de otro, repartir solo cuesta más.

1. **Partir.** Cada subagente recibe una pregunta y los archivos que le tocan. Dos no escriben nunca en el mismo
   archivo. Lo normal es que solo lean, y que escriba la sesión principal.
2. **Encargar.** El encargo dice qué se busca, qué se sabe ya (para que no lo repita), qué no puede hacer, cuántos
   hallazgos caben y que termine con lo que no ha podido comprobar. Se lanzan todos a la vez.
3. **Contrastar.** La sesión principal abre el código de cada hallazgo antes de aceptarlo. Si dos subagentes no
   coinciden, o si el fallo es grave, lo decide un test que falle.
4. **Integrar.** Un tema por commit, con su test. Los revisores que correspondan miran el resultado, y otra vez lo
   que se corrija por ellos, hasta que solo queden detalles.
5. **Probar y documentar.** `verify-change`, y los documentos en el mismo cambio.

Mientras la sesión principal compila, los demás no ejecutan `cargo`: se bloquean entre sí y no hay memoria para
dos. Si alguno tiene que escribir, que sea en su propia copia (`isolation: worktree`) y de uno en uno: cada copia
compila aparte y ocupa varios GB.

### Un ejemplo: la auditoría del 2026-12-28

Siete subagentes a la vez, todos de solo lectura, sobre el repositorio entero:

| Pregunta | Subagente | Hallazgos | Tokens | Tiempo |
|---|---|---|---|---|
| Arquitectura: qué falla cuando falla el entorno | `Plan` | 8 | 356.163 | 18 min |
| Del check al aviso | `rust-reviewer` | 10 | 367.851 | 6 min |
| Colectores: SNMP, flujos, multi-sitio | `rust-reviewer` | 6 | 265.699 | 7 min |
| Esquema y consultas, con tiempos medidos | `sqlite-reviewer` | 9 | 291.123 | 20 min |
| Seguridad y permisos | `security-reviewer` | 7 | 90.254 | 5 min |
| Interfaz web | `general-purpose`, con `web-reviewer.md` | 10 | 180.113 | 2 min |
| Documentos contra código | `general-purpose` | 15 | 152.780 | 4 min |

En total, 1,7 millones de tokens y 20 minutos. Dos de los fallos más graves los encontraron dos subagentes cada uno,
sin verse: es la mejor señal de que un hallazgo es cierto. Una auditoría así compensa antes de una versión, no
después de cada cambio. Los hallazgos y lo que se hizo con cada uno están en la sección P de
[AUDIT_FINAL_REPORT.md](../AUDIT_FINAL_REPORT.md).

### Revisar lo corregido

El 2026-12-31, con las correcciones ya en commits, los revisores del proyecto las miraron en ocho rondas. Cada
una veía solo lo que había cambiado desde la anterior, en una copia aparte (`git worktree`) para poder seguir trabajando:

| Ronda | Subagentes, a la vez | Tokens | Tiempo |
|---|---|---|---|
| 1, la rama entera | `rust-reviewer` (dos), `security-reviewer`, `sqlite-reviewer`, `web-reviewer` | 1.132.376 | 8 min |
| 2 | `rust-reviewer`, `security-reviewer`, `sqlite-reviewer`, `web-reviewer` | 604.611 | 5 min |
| 3 | `rust-reviewer`, `security-reviewer`, `web-reviewer` | 451.958 | 4 min |
| 4 | `rust-reviewer`, `web-reviewer` | 206.761 | 3 min |
| 5 | `rust-reviewer`, `web-reviewer` | 258.964 | 3 min |
| 6 | `rust-reviewer`, `web-reviewer` | 203.362 | 2 min |
| 7, solo la página | `web-reviewer` | 55.416 | 1 min |
| 8, solo un commit del servidor | `rust-reviewer` | 65.587 | 1 min |

En total, 3 millones de tokens: más que la auditoría. Las primeras rondas encontraron fallos serios en las
propias correcciones, y casi todas alguno que la anterior había metido. Por eso una sola no basta cuando el cambio es
grande, y por eso conviene que cada una mire poco: la de un commit cuesta casi veinte veces menos que la de la rama.
Se para cuando una ronda solo trae detalles, como la octava.

Lo que vino después, los cinco puntos de la [hoja de ruta](ROADMAP.md#after-the-audit-2026-12-31), se revisó ese mismo
día con esa medida: una ronda sobre la rama entera y otra solo sobre lo que había corregido la primera.

| Ronda | Subagentes, a la vez | Tokens | Tiempo | Hallazgos |
|---|---|---|---|---|
| 1, la rama | `rust-reviewer` (dos, con media rama cada uno), `security-reviewer`, `sqlite-reviewer`, `web-reviewer` | 735.422 | 5 min | 13, ninguno grave |
| 2, solo las correcciones | `rust-reviewer`, `web-reviewer` | 174.131 | 2 min | 1, que había metido una de ellas |

Uno de los más útiles no era un fallo, sino una nota sobre cuánta memoria podían ocupar las tendencias. Medirlo dio
415 MB, de los 512 que tiene el contenedor. Una sospecha así se mide antes de aceptarla y antes de descartarla.

Que un test pase no dice que sirva. Los de cada corrección se probaron además deshaciéndola: si ninguno falla, falta
un test o sobra código. Así aparecieron varios tests que faltaban y alguna condición que ya no hacía nada.

## Lo que hay que hacer a mano

| Qué | Por qué | Cómo |
|---|---|---|
| Arrancar Docker | Sin él no se ejecutan `promtool`, `actionlint`, `gitleaks`, la imagen ni el stack de Compose | Arrancarlo antes de `./scripts/check.sh`. Si no, eso solo lo comprueba la CI. En WSL, con Docker Desktop, hay que activar además la distribución en *Settings → Resources → WSL integration* |
| Iniciar sesión en GitHub | Son credenciales de una persona | `gh auth login`, después de instalar `gh`. Sin él se puede ver si la CI pasa, pero no sus registros |
| Preparar otra máquina | Los plugins se instalan una vez en cada una | Las órdenes de [.claude/README.md](../.claude/README.md#en-otra-máquina) |

## Cómo se mantiene este documento

- **Al añadir, quitar o cambiar una herramienta,** en el mismo commit: su fila en «Decisiones» y, si se añade, su
  apartado. Lo que se descarta también se apunta, con el motivo, para no volver a evaluarlo desde cero.
- **Cuando salga otra versión de ECC,** basta con mirar lo que ha cambiado en las piezas de la tabla y los nombres
  nuevos. Se clona en un directorio aparte y se lee: no se ejecuta ni se instala.
- **Una herramienta se queda si evita un fallo real o ahorra un paso que se repite.** La que lleve tiempo sin
  usarse se quita.

| Fecha | Cambio |
|---|---|
| 2026-12-24 | Primera evaluación de ECC 2.2.3. Tres subagentes, dos skills y tres plugins |
| 2026-12-28 | Segunda evaluación. `web-reviewer`, `axe-core`, la lista de migraciones, la cobertura y el reparto del trabajo |
| 2026-12-31 | `verify.py` puede dejar fuera un paso, diciendo por qué. `web-reviewer`, comprobado con su nombre. Cómo se revisa lo corregido y lo que cuesta. El código de Windows y de macOS se comprueba desde Linux [sin instalar otro compilador](TESTING.md#checking-windows-and-macos-from-linux) |
