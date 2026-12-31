---
name: verify-change
description: Comprueba un cambio de netwatch antes de darlo por terminado y prepara el informe de cierre con cifras medidas. Úsala al acabar una tarea que toque código, migraciones, scripts, la UI web o el stack de Compose, antes del commit, y otra vez después del commit para el informe.
allowed-tools: Bash(python3 "${CLAUDE_SKILL_DIR}/verify.py" *)
---

# Comprobar un cambio

Esto es lo que exige el cambio actual, según la tabla «Cuándo está terminado» de CLAUDE.md:

!`python3 "${CLAUDE_SKILL_DIR}/verify.py"`

## Antes del commit

1. Ejecútalo en segundo plano, porque tarda minutos: `python3 "${CLAUDE_SKILL_DIR}/verify.py" --run`.
   No edites nada mientras tanto: si el árbol cambia, los resultados no valen.
2. Si falla un test, repítelo aislado (`cargo test --locked --all-features NOMBRE`). Uno que solo falla a
   veces no es ruido: en `docs/TESTING.md`, «A test that fails only in the CI», está cómo reproducirlo. Los
   fallos conocidos están en `scripts/known-failures.txt`.
3. Si los tests web fallan con `libasound.so.2`, le falta esa librería a Chromium en esta máquina: no es el
   código.
4. Prueba a mano lo que salga como «sin comprobación automática».
5. El paso `compose` compila netwatch dentro de su imagen: varios gigas de disco. Si no los hay, déjalo fuera con
   `--skip compose "no hay disco"` y prueba el stack con el binario ya compilado (`docs/TESTING.md`, «Docker
   Compose stack»).

## Después del commit

Carga otra vez esta skill, porque el permiso para ejecutar el script solo dura el turno en que se carga. Luego
ejecuta `python3 "${CLAUDE_SKILL_DIR}/verify.py" --report` y pega su salida tal cual en el informe de cierre.
Los resultados siguen valiendo tras el commit mientras el contenido de los archivos sea el mismo; si no, sale
`SIN EJECUTAR` y hay que repetir el paso anterior.

Lo que salga como `NO VERIFICADO` se dice en el informe, con su motivo. No lo des por hecho.

Antes de un push hace falta además `./scripts/check.sh` completo.
