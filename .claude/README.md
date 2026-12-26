# Configuración de Claude Code para Netwatch

Lo que Claude Code carga al abrir este repositorio. `tests/claude_config_test.py` comprueba que los
subagentes y las skills no citen archivos que ya no existen.

## Qué hay

| Pieza | Para qué | Cuándo actúa |
|---|---|---|
| Subagente `rust-reviewer` | Errores que se tragan, incidentes que no se abren, bloqueos en async, cambios sin test | Antes del commit (lo pide `CLAUDE.md`) |
| Subagente `security-reviewer` | Roles, SSRF, datos de red no fiables, secretos | Igual, si se tocan esas partes |
| Subagente `sqlite-reviewer` | Pérdida de datos en cascada, bloqueos, índices, tablas que crecen | Igual, con SQL o migraciones |
| Skill `verify-change` | Ejecuta lo que exige cada cambio y prepara el informe con cifras medidas | Al terminar, o con `/verify-change` |
| Skill `new-migration` | Migraciones de SQLite con sqlx sin perder datos | Antes de escribir una, o con `/new-migration` |
| Plugin `security-guidance` | Avisa al editar código peligroso y busca claves reales en lo que se acaba de commitear, a tiempo de corregirlo antes del push. Las reglas propias están en `security-patterns.json` | Solo, tras cada edición y cada commit |
| Plugin `claude-security` | Análisis de seguridad completo, modelo de amenazas | Solo con `/claude-security` |
| Plugin `rust-analyzer-lsp` | Definiciones, referencias y errores de compilación tras cada edición | Solo, al abrir un archivo `.rs` |

Los subagentes no tienen herramientas de edición, y sus instrucciones les prohíben cambiar archivos y ejecutar
`cargo`.

Se probaron el 2026-12-24 con seis defectos puestos a propósito en una copia del repo: un error tragado en
`retention_prune`, una ruta con conversaciones bajo `/health`, un fallo de la base mostrado como lista vacía,
un límite quitado en `netflow.rs`, una tabla padre rehecha con `DROP TABLE` y un `INSERT OR REPLACE` sobre
`devices`. `rust-reviewer` encontró los seis; los otros dos, los de su área. Después, con el último cambio real
del repo sin commitear, una sesión normal cargó `new-migration` y lanzó los tres revisores sin pedírselo.

## Lo que cuesta

Medido el 2026-12-24 en WSL con 7,7 GB de RAM:

- `security-guidance`: 0 tokens fijos, solo los de cada aviso, y unos 0,45 s por edición y por mensaje.
- Cada revisión de aquel cambio de 5 archivos, a precio de API: `rust-reviewer` 0,14 $ y 29 s,
  `sqlite-reviewer` 0,14 $ y 35 s, `security-reviewer` 0,94 $ y 209 s (usa Opus).
- `claude-security`: unos 1.900 tokens fijos por sesión. Un análisis gasta mucho más y pide confirmación.
- `rust-analyzer`: unos 2,8 GB de RAM mientras la sesión sigue abierta. Si falta memoria,
  `claude plugin disable rust-analyzer-lsp@claude-plugins-official`.

## Decisiones

- **`ENABLE_CODE_SECURITY_REVIEW=0`** (en `settings.json`) apaga las revisiones con LLM de
  `security-guidance`: una por turno y otra por commit, además de descargar unos 450 MB. Para ese trabajo
  está `security-reviewer`, que conoce el repo y solo se lanza cuando toca. Para activarlas, quita la
  variable.
- **`scripts/check.sh` puede decir que hay otro `cargo` en marcha** justo después de una edición: es la
  comprobación de `rust-analyzer` al guardar. Dura unos segundos; repite la orden.

## En otra máquina

```bash
rustup component add rust-analyzer
claude plugin install rust-analyzer-lsp@claude-plugins-official
claude plugin install security-guidance@claude-plugins-official --scope project
claude plugin install claude-security@claude-plugins-official --scope project
```

## Origen

Los subagentes y las skills parten de ideas de [ECC](https://github.com/affaan-m/ECC) 2.2.3 (licencia MIT,
© 2026 Affaan Mustafa): `rust-reviewer`, `silent-failure-hunter`, `security-reviewer`, `database-reviewer`,
`verification-loop` y `database-migrations`. Están reescritos con las reglas y los archivos de Netwatch.

ECC no se instala entero, por estos motivos:

- Trae 72 agentes, 329 skills y 99 comandos, casi todos para otros lenguajes. Solo sus descripciones ocupan
  unos 33.000 tokens (estimación: caracteres entre 4), y Claude Code recorta la lista de skills cuando pasa
  del 1 % del contexto.
- Sus 32 hooks actúan en casi todas las herramientas, y uno deniega por defecto la primera edición de un archivo.
- Su `database-reviewer` y su `database-migrations` no cubren SQLite.
- Su `rust-patterns` pone como ejemplo correcto `expect()` y `panic!` fuera de los tests, que aquí están
  prohibidos.
