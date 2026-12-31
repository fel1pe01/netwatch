#!/usr/bin/env python3
"""Qué comprobaciones exige un cambio, ejecutarlas y preparar el informe de cierre.

  verify.py            Dice qué hay que ejecutar y por qué. No ejecuta nada.
  verify.py --run      Lo ejecuta, con un log por paso, y guarda los resultados.
  verify.py --report   Informe de cierre con la salida literal de git, ls y los totales medidos.

Mira los cambios sin commitear o, si no hay, el último commit; --since REV cambia el punto de partida.
--skip PASO MOTIVO no ejecuta un paso, que queda como NO VERIFICADO: compose compila netwatch dentro de su
imagen, y eso no cabe en cualquier disco.
Las reglas son la tabla «Cuándo está terminado» de CLAUDE.md. No sustituye a scripts/check.sh, que es la
validación completa antes de un push. Solo usa la biblioteca estándar.

Códigos de salida, como check.sh: 0 correcto, 1 algo falló, 3 sin fallos pero incompleto.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
OUT = ROOT / "target" / "verify-change"
STATE = OUT / "results.json"

CODE = r"^(src|migrations|web|tests/fixtures)/|^tests/[^/]+\.(rs|yaml)$|^(build\.rs|Cargo\.(toml|lock))$"
READ_BY_RUST_TESTS = r"^(config\.example|compose)\.yaml$|^(grafana|prometheus)/"
DEPENDENCIES = r"^Cargo\.(toml|lock)$|^\.cargo/"

# (paso, comando, rutas que lo exigen)
CHECKS = [
    ("fmt", "cargo fmt --all -- --check", CODE),
    ("clippy", "cargo clippy --locked --all-targets --all-features -- -D warnings", CODE),
    ("test", "cargo test --locked --all-targets --all-features --no-fail-fast", f"{CODE}|{READ_BY_RUST_TESTS}"),
    ("doc-test", "cargo test --locked --doc --all-features", CODE),
    ("release", "cargo build --locked --release", CODE),
    ("web", "npm run test:web", r"^web/|^tests/web_ui\.test\.cjs$|^package(-lock)?\.json$"),
    ("scripts", "python3 -m unittest discover -s tests -p '*_test.py' -v",
     r"^scripts/([^/]+\.py|((backup|restore)_stack|backup_crypto)\.sh)$|^tests/[^/]+_test\.py$|^\.claude/|^CLAUDE\.md$"
     r"|^\.github/workflows/|^Dockerfile$|^scripts/(release_version|check_secrets)\.sh$|^docs/ROADMAP\.md$"
     r"|^alertmanager/|^Cargo\.(toml|lock)$|^THIRD-PARTY-NOTICES\.txt$"),
    ("backup", "./scripts/backup_restore_drill.sh",
     r"^src/storage\.rs$|^migrations/|^scripts/(backup|restore|backup_crypto|backup_restore_drill)\.sh$"),
    ("e2e", "./scripts/e2e_smoke.sh",
     r"^src/(main|api|metrics|state_metrics|topology\w*|monitoring/metrics)\.rs$|^scripts/e2e_smoke\.sh$"),
    ("promtool", "./scripts/check_observability.sh",
     r"^compose\.yaml$|^(prometheus|alertmanager)/|^scripts/check_observability\.sh$"),
    ("actionlint", "./scripts/check_workflows.sh", r"^\.github/workflows/|^scripts/check_workflows\.sh$"),
    ("secrets", "./scripts/check_secrets.sh", r"^\.gitleaks\.toml$|^scripts/check_secrets\.sh$"),
    ("compose", "./scripts/compose_smoke.sh",
     r"^compose\.yaml$|^(prometheus|grafana|alertmanager)/|^scripts/((backup|restore)_stack|backup_crypto|compose_smoke)\.sh$"
     r"|^scripts/compose_smoke/"),
    ("image", "docker build --pull -t netwatch:check .", r"^Dockerfile$|^\.dockerignore$"),
    ("deny", "cargo deny check advisories bans licenses sources", DEPENDENCIES),
    ("audit", "cargo audit", DEPENDENCIES),
]


def git(*args: str) -> str:
    return subprocess.run(["git", *args], cwd=ROOT, check=True, capture_output=True, text=True).stdout


def changed_files(since: str | None) -> tuple[str, list[str]]:
    """El punto de partida y los archivos que han cambiado desde él, con los que aún no están en git."""
    since = since or ("HEAD" if git("status", "--porcelain").strip() else "HEAD~1")
    diff = git("diff", "--name-only", "--no-renames", "-z", since)
    untracked = git("ls-files", "--others", "--exclude-standard", "-z")
    return since, sorted({f for f in (diff + untracked).split("\0") if f})


def registers_metrics(path: str) -> bool:
    file = ROOT / path
    return path.startswith("src/") and file.is_file() and bool(re.search(r"\bregister_\w+!", file.read_text()))


def plan(files: list[str]) -> dict[str, list[str]]:
    """Paso → archivos que lo exigen, en el orden de CHECKS."""
    why = {name: [f for f in files if re.search(paths, f)] for name, _, paths in CHECKS}
    why["e2e"] += [f for f in files if f not in why["e2e"] and registers_metrics(f)]
    if why["e2e"] and not why["release"]:
        why["release"] = ["(el E2E usa el binario release)"]
    return {name: reasons for name, reasons in why.items() if reasons}


def uncovered(files: list[str]) -> list[str]:
    """Archivos que ningún paso comprueba, sin contar la documentación."""
    return [f for f in files if not f.endswith(".md") and not plan([f])]


def blocked(step: str) -> str | None:
    """Por qué no se puede ejecutar ahora un paso, si es que no se puede."""
    if step == "e2e":
        with socket.socket() as s:
            if s.connect_ex(("127.0.0.1", 8080)) == 0:
                return "el puerto 8080 está ocupado"
    if step == "web" and not (ROOT / "node_modules").is_dir():
        return "faltan las dependencias: npm ci && npx playwright install --only-shell chromium"
    if step in ("promtool", "actionlint", "secrets", "compose", "image"):
        if not shutil.which("docker"):
            return "no hay Docker"
        try:
            if subprocess.run(["docker", "info"], capture_output=True, timeout=15).returncode != 0:
                return "Docker no responde"
        except subprocess.TimeoutExpired:
            return "Docker no responde"
    return None


def tree_id() -> str:
    """Hash del contenido de todo lo que no está ignorado. No cambia al hacer commit de lo ya probado."""
    digest = hashlib.sha256()
    for name in sorted(set(git("ls-files", "-co", "--exclude-standard", "-z").split("\0"))):
        file = ROOT / name
        if name and file.is_file():
            digest.update(name.encode() + b"\0" + hashlib.sha256(file.read_bytes()).digest())
    return digest.hexdigest()


def totals(log: str) -> str:
    """Los totales de `cargo test`, con el formato del comando de CLAUDE.md."""
    found = re.findall(r"^test result: .*? (\d+) passed; (\d+) failed; (\d+) ignored", log, re.M)
    passed, failed, ignored = (sum(int(row[i]) for row in found) for i in range(3))
    return f"passed={passed} failed={failed} ignored={ignored}" if found else ""


def load(tree: str) -> dict[str, dict]:
    try:
        state = json.loads(STATE.read_text())
    except (OSError, ValueError):
        return {}
    return state["results"] if state.get("tree") == tree else {}


def run(steps: list[str], skip: dict[str, str]) -> int:
    OUT.mkdir(parents=True, exist_ok=True)
    env = {"CARGO_BUILD_JOBS": "2", **os.environ}  # el mismo límite que check.sh, por la RAM
    tree = tree_id()
    results = load(tree)
    for name, command, _ in CHECKS:
        if name not in steps:
            continue
        reason = skip.get(name) or blocked(name)
        if name == "e2e" and results.get("release", {}).get("status") != "OK":
            reason = "el build release no ha pasado"
        if reason:
            results[name] = {"status": "NO VERIFICADO", "seconds": 0, "detail": reason}
            print(f"- {name}: NO VERIFICADO, {reason}", flush=True)
            continue
        print(f"▶ {name}: {command}", flush=True)
        log, start = OUT / f"{name}.log", time.monotonic()
        with log.open("w") as out:
            code = subprocess.run(command, shell=True, cwd=ROOT, env=env, stdout=out, stderr=out).returncode
        text = log.read_text(errors="replace")
        results[name] = {
            "status": "FALLO" if code else "OK",
            "seconds": round(time.monotonic() - start),
            "detail": totals(text) if name in ("test", "doc-test") else "",
        }
        print(f"  {results[name]['status']} en {results[name]['seconds']} s {results[name]['detail']}", flush=True)
        if code:
            failed = re.findall(r"^test (.+) \.\.\. FAILED$", text, re.M)
            print("\n".join(f"    {t}" for t in failed) or "\n".join("    " + x for x in text.splitlines()[-15:]))
            print(f"    log: {log.relative_to(ROOT)}", flush=True)
    if tree_id() != tree:
        print("AVISO: el árbol ha cambiado durante la ejecución; estos resultados no valen.")
        STATE.unlink(missing_ok=True)
        return 3
    STATE.write_text(json.dumps({"tree": tree, "results": results}, ensure_ascii=False, indent=1))
    return exit_code(steps, results)


def exit_code(steps: list[str], results: dict[str, dict]) -> int:
    status = {results.get(s, {}).get("status", "SIN EJECUTAR") for s in steps}
    return 1 if "FALLO" in status else 3 if status - {"OK"} else 0


def report(steps: list[str]) -> int:
    results = load(tree_id())
    for command in ("git show --stat HEAD", "ls tests/", "git status --short"):
        output = subprocess.run(command.split(), cwd=ROOT, check=True, capture_output=True, text=True).stdout
        print(f"$ {command}\n{output}")
    print("Comprobaciones de este contenido exacto (target/verify-change/):")
    for name, command, _ in CHECKS:
        if name in steps or name in results:
            r = results.get(name, {"status": "SIN EJECUTAR", "seconds": 0, "detail": "repite --run"})
            print(f"  {r['status']:<13} {name:<9} {r['seconds']:>4} s  {r['detail'] or command}")
    return exit_code(steps, results)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--run", action="store_true", help="ejecuta lo que exige el cambio")
    mode.add_argument("--report", action="store_true", help="prepara el informe de cierre")
    parser.add_argument("--since", metavar="REV", help="punto de partida del cambio")
    parser.add_argument("--skip", nargs=2, action="append", default=[], metavar=("PASO", "MOTIVO"),
                        help="con --run, no ejecuta ese paso y dice por qué")
    args = parser.parse_args()
    if unknown := {name for name, _ in args.skip} - {name for name, *_ in CHECKS}:
        parser.error(f"no hay ningún paso {', '.join(sorted(unknown))}")

    since, files = changed_files(args.since)
    required = plan(files)
    if args.report:
        return report(list(required))
    print(f"{len(files)} archivo(s) cambiados desde {since}.")
    for name, reasons in required.items():
        more = f" y {len(reasons) - 3} más" if len(reasons) > 3 else ""
        print(f"- {name}: {dict((n, c) for n, c, _ in CHECKS)[name]}\n    por {', '.join(reasons[:3])}{more}")
    if not required:
        print("Ninguna comprobación automática: solo hay documentación o archivos sin paso asignado.")
    if rest := uncovered(files):
        print(f"Sin comprobación automática, pruébalos a mano: {', '.join(rest)}")
    return run(list(required), dict(args.skip)) if args.run else 0


if __name__ == "__main__":
    sys.exit(main())
