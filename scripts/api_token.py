#!/usr/bin/env python3
"""Gestiona los tokens de API de Netwatch (ver docs/AUTH.md).

Cada token es un secreto aleatorio guardado en el .env (VAR=valor) y
registrado en auth.tokens de la configuración como "${VAR}", de modo que el
valor nunca se escribe en el YAML. Netwatch lee el .env al arrancar y con SIGHUP.

Subcomandos:
  create NOMBRE [--role R]  Genera el token, lo guarda en .env y lo registra
                            (el de un agente, con --role agent --site SITIO)
  list                      Lista los tokens registrados (sin mostrar valores)
  rotate NOMBRE             Cambia el valor en .env (la config no cambia)
  revoke NOMBRE             Lo quita de la config y del .env
  verify NOMBRE [--url U]   Comprueba contra un Netwatch en marcha que el token
                            se acepta y qué rol tiene

NOMBRE es un identificador corto (p. ej. "grafana"); la variable será
NETWATCH_GRAFANA_TOKEN. También se acepta directamente el nombre de la variable.
Un cambio vale desde que Netwatch lo lee: pkill -HUP -x netwatch, o un reinicio.
En Windows no hay señales: siempre un reinicio.
Solo usa la biblioteca estándar.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import secrets
import shutil
import stat
import sys
import tempfile
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ROLES = {
    "viewer": ["Read"],
    "operator": ["Read", "Write"],
    "administrator": ["Read", "Write", "Configure", "Admin"],
    # Un agente multi-sitio: solo envía al central, no lee nada.
    "agent": [],
}
NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,31}$")
VAR_RE = re.compile(r"^[A-Z_][A-Z0-9_]{0,63}$")
USER_RE = re.compile(r"^[A-Za-z0-9._@-]{1,64}$")
AGENT_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
ENTRY_RE = re.compile(r'^    "(?P<key>[^"]*)":\s*$')
TOP_LEVEL_RE = re.compile(r"^\S")
# Cómo hacer que un Netwatch en marcha lea los cambios
APPLY = "reinícialo" if os.name == "nt" else "pkill -HUP -x netwatch, o reinícialo"


class Fail(Exception):
    """Error de uso: se imprime sin traza y sale con código 1."""


# --- utilidades de archivos -------------------------------------------------


def write_atomic(path: Path, text: str, mode: int | None = None) -> None:
    """Escribe con reemplazo atómico, conservando (o fijando) los permisos."""
    if mode is None:
        mode = stat.S_IMODE(path.stat().st_mode) if path.exists() else 0o644
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(text)
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise


def resolve_var(ident: str) -> str:
    if VAR_RE.match(ident):
        return ident
    if not NAME_RE.match(ident):
        raise Fail(
            f"nombre no válido: {ident!r} (minúsculas, dígitos, '-' o '_', máx. 32)"
        )
    return f"NETWATCH_{ident.upper().replace('-', '_')}_TOKEN"


def new_token() -> str:
    return "nw_" + secrets.token_urlsafe(32)


def mask(value: str) -> str:
    return f"…{value[-4:]}" if len(value) > 8 else "…"


# --- .env (se lee como datos: nunca se ejecuta) -------------------------------


def env_line_var(line: str) -> str | None:
    match = re.match(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)=", line)
    return match.group(1) if match else None


def env_value(raw: str) -> str:
    value = raw.split("=", 1)[1].rstrip("\r\n")
    quoted = re.match(r"""^\s*(["'])(.*)\1\s*$""", value)
    if quoted:
        return quoted.group(2)
    return re.split(r"\s+#", value, maxsplit=1)[0].strip()


class EnvFile:
    def __init__(self, path: Path):
        self.path = path
        self.lines = (
            path.read_text(encoding="utf-8").splitlines(keepends=True)
            if path.exists()
            else []
        )

    def get(self, var: str) -> str | None:
        found = None
        for line in self.lines:
            if env_line_var(line) == var:
                found = env_value(line)
        return found

    def set(self, var: str, value: str) -> None:
        new_line = f"{var}={value}\n"
        indexes = [i for i, l in enumerate(self.lines) if env_line_var(l) == var]
        if indexes:
            self.lines[indexes[-1]] = new_line
            for i in reversed(indexes[:-1]):
                del self.lines[i]
        else:
            if self.lines and not self.lines[-1].endswith("\n"):
                self.lines[-1] += "\n"
            self.lines.append(new_line)

    def remove(self, var: str) -> bool:
        before = len(self.lines)
        self.lines = [l for l in self.lines if env_line_var(l) != var]
        return len(self.lines) != before

    def save(self) -> list[str]:
        notes = []
        if os.name != "posix":
            # Allí `chmod` no impide que otros lo lean
            notes.append(
                f"{self.path} tiene secretos, y lo lee quien pueda leer su carpeta: "
                f'compruébalo con icacls "{self.path}"'
            )
        elif self.path.exists():
            current = stat.S_IMODE(self.path.stat().st_mode)
            if current & 0o077:
                notes.append(
                    f"{self.path}: permisos {oct(current)} → 0o600 (contiene secretos)"
                )
        write_atomic(self.path, "".join(self.lines), 0o600)
        return notes


# --- config.yaml (edición por líneas: conserva comentarios y formato) ----------


class Config:
    def __init__(self, path: Path):
        self.path = path
        self.lines = path.read_text(encoding="utf-8").splitlines(keepends=True)

    def _auth_block(self) -> tuple[int, int] | None:
        start = next((i for i, l in enumerate(self.lines) if l.startswith("auth:")), None)
        if start is None:
            return None
        end = len(self.lines)
        for i in range(start + 1, len(self.lines)):
            if TOP_LEVEL_RE.match(self.lines[i]) and not self.lines[i].startswith("#"):
                end = i
                break
        return start, end

    def _tokens_line(self) -> int | None:
        block = self._auth_block()
        if block is None:
            return None
        start, end = block
        return next(
            (i for i in range(start + 1, end) if re.match(r"^  tokens:", self.lines[i])),
            None,
        )

    def entries(self) -> list[dict]:
        """Entradas de auth.tokens: clave, usuario, rol y rango de líneas."""
        tokens = self._tokens_line()
        block = self._auth_block()
        if tokens is None or block is None:
            return []
        result, i, end = [], tokens + 1, block[1]
        while i < end:
            match = ENTRY_RE.match(self.lines[i])
            if not match:
                if re.match(r"^  \S", self.lines[i]):
                    break  # siguiente clave de auth (public_paths, ...)
                i += 1
                continue
            j = i + 1
            fields = {}
            while j < end and (
                self.lines[j].startswith("      ") or not self.lines[j].strip()
            ):
                field = re.match(r'^      (\w+):\s*"?([^"\n]*)"?', self.lines[j])
                if field:
                    fields[field.group(1)] = field.group(2)
                j += 1
            while j > i + 1 and not self.lines[j - 1].strip():
                j -= 1
            key = match.group("key")
            var = re.fullmatch(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}", key)
            result.append(
                {
                    "key": key,
                    "var": var.group(1) if var else None,
                    "username": fields.get("username", "?"),
                    "role": fields.get("role", "?"),
                    "site": fields.get("site_id"),
                    "lines": (i, j),
                }
            )
            i = j
        return result

    def find(self, var: str) -> dict | None:
        return next((e for e in self.entries() if e["var"] == var), None)

    def add(self, var: str, username: str, role: str, site: str | None = None) -> None:
        perms = ", ".join(f'"{p}"' for p in ROLES[role])
        entry = [
            f'    "${{{var}}}":\n',
            f'      username: "{username}"\n',
            f'      role: "{role}"\n',
            f"      permissions: [{perms}]\n",
        ]
        if site:
            entry.append(f'      site_id: "{site}"\n')
        tokens = self._tokens_line()
        if tokens is not None:
            line = self.lines[tokens]
            if re.match(r"^  tokens:\s*\{\s*\}\s*(#.*)?$", line):
                self.lines[tokens] = "  tokens:\n"
            elif not re.match(r"^  tokens:\s*(#.*)?$", line):
                raise Fail(
                    f"{self.path}:{tokens + 1}: formato de auth.tokens no reconocido;"
                    " edítalo a mano (ver docs/AUTH.md)"
                )
            self.lines[tokens + 1 : tokens + 1] = entry
            return
        block = self._auth_block()
        if block is None:
            if self.lines and not self.lines[-1].endswith("\n"):
                self.lines[-1] += "\n"
            self.lines += ["\n", "auth:\n", "  enabled: true\n", "  tokens:\n", *entry]
        else:
            self.lines[block[0] + 1 : block[0] + 1] = ["  tokens:\n", *entry]

    def remove(self, var: str) -> bool:
        entry = self.find(var)
        if entry is None:
            return False
        start, end = entry["lines"]
        del self.lines[start:end]
        tokens = self._tokens_line()
        if tokens is not None and not self.entries():
            self.lines[tokens] = "  tokens: {}\n"
        return True

    def save(self) -> None:
        write_atomic(self.path, "".join(self.lines))


def open_config(path: Path, create: bool) -> Config:
    if not path.exists():
        if not create:
            raise Fail(f"no existe {path} (créalo con: create NOMBRE)")
        example = ROOT / "config.example.yaml"
        if not example.exists():
            raise Fail(f"no existe {path} ni {example}")
        shutil.copyfile(example, path)
        print(f"• Creado {path} a partir de config.example.yaml")
    return Config(path)


# --- subcomandos ----------------------------------------------------------------


def cmd_create(args) -> int:
    var = resolve_var(args.name)
    username = args.username or args.name.lower()
    if not (AGENT_RE if args.role == "agent" else USER_RE).match(username):
        raise Fail(f"usuario no válido: {username!r}")
    if args.role == "agent" and not args.site:
        raise Fail("falta --site: el sitio del agente, para que no pueda decir que es de otro")
    if args.role != "agent" and args.site:
        raise Fail("--site es solo para --role agent")
    if args.site and not AGENT_RE.fullmatch(args.site):
        raise Fail(f"sitio no válido: {args.site!r}")
    env = EnvFile(args.env_file)
    config = open_config(args.config, create=True)
    if config.find(var):
        raise Fail(f"{var} ya está registrado en {args.config} (usa rotate o revoke)")
    if env.get(var):
        raise Fail(f"{var} ya existe en {args.env_file} (usa rotate o revoke)")
    token = new_token()
    config.add(var, username, args.role, args.site)
    env.set(var, token)
    notes = env.save()
    config.save()
    for note in notes:
        print(f"• {note}")
    print(f"✓ Token creado: {var} (usuario {username}, rol {args.role})")
    print(f"  .env:   {args.env_file}")
    print(f"  config: {args.config} (auth.tokens → \"${{{var}}}\")")
    if args.quiet:
        print(f"  Valor:  {mask(token)} (consúltalo en {args.env_file})")
    else:
        print(f"  Valor:  {token}")
    print(f"  Vale desde que Netwatch lo lea ({APPLY}); después: verify", args.name)
    if args.role == "agent":
        print(f'  En el agente: upstream.agent_id: "{username}", upstream.site_id: "{args.site}"'
              " y ese valor en NETWATCH_UPSTREAM_TOKEN (su .env)")
    return 0


def cmd_list(args) -> int:
    config = open_config(args.config, create=False)
    env = EnvFile(args.env_file)
    entries = config.entries()
    if not entries:
        print(f"No hay tokens en {args.config} (auth.tokens vacío): toda la API da 401.")
        return 0
    print(f"{'VARIABLE / CLAVE':34} {'USUARIO':16} {'ROL':22} ESTADO")
    for entry in entries:
        if entry["var"]:
            value = os.environ.get(entry["var"]) or env.get(entry["var"])
            where = "entorno" if os.environ.get(entry["var"]) else ".env"
            state = f"en {where} ({mask(value)})" if value else "FALTA: Netwatch no arrancará"
            label = entry["var"]
        else:
            state = "valor literal en el YAML (no gestionado)"
            label = "literal " + mask(entry["key"])
        role = entry["role"]
        if role == "agent":
            role += f" ({entry['site'] or 'SIN SITIO'})"
        print(f"{label:34} {entry['username']:16} {role:22} {state}")
    return 0


def cmd_rotate(args) -> int:
    var = resolve_var(args.name)
    config = open_config(args.config, create=False)
    if not config.find(var):
        raise Fail(f"{var} no está registrado en {args.config} (usa create)")
    env = EnvFile(args.env_file)
    token = new_token()
    env.set(var, token)
    for note in env.save():
        print(f"• {note}")
    print(f"✓ Nuevo valor para {var} en {args.env_file}")
    print(f"  Valor:  {mask(token) if args.quiet else token}")
    print(f"  El anterior sigue valiendo hasta que Netwatch lea el nuevo ({APPLY}).")
    return 0


def cmd_revoke(args) -> int:
    var = resolve_var(args.name)
    config = open_config(args.config, create=False)
    if not args.yes:
        try:
            if not sys.stdin.isatty():
                raise EOFError
            answer = input(f"¿Revocar {var}? Los clientes que lo usen recibirán 401 [s/N] ")
        except EOFError:  # en Windows, NUL también dice ser un terminal
            raise Fail("revoke necesita --yes cuando no hay terminal interactiva") from None
        if answer.strip().lower() not in {"s", "si", "sí", "y", "yes"}:
            print("Cancelado.")
            return 1
    removed_config = config.remove(var)
    env = EnvFile(args.env_file)
    removed_env = env.remove(var)
    if not removed_config and not removed_env:
        raise Fail(f"{var} no aparece ni en {args.config} ni en {args.env_file}")
    if removed_config:
        config.save()
    if removed_env:
        env.save()
    print(f"✓ {var} revocado (config: {'sí' if removed_config else 'no estaba'}, "
          f".env: {'sí' if removed_env else 'no estaba'}).")
    print(f"  Sigue valiendo hasta que Netwatch lea el cambio ({APPLY}).")
    return 0


def http_status(url: str, token: str, method: str = "GET", body: bytes | None = None) -> int:
    request = urllib.request.Request(url, data=body, method=method)
    request.add_header("Authorization", f"Bearer {token}")
    if body is not None:
        request.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            return response.status
    except urllib.error.HTTPError as error:
        return error.code


def cmd_verify(args) -> int:
    var = resolve_var(args.name)
    token = os.environ.get(var) or EnvFile(args.env_file).get(var)
    if not token:
        raise Fail(f"{var} no está ni en el entorno ni en {args.env_file}")
    base = args.url.rstrip("/")
    try:
        read = http_status(f"{base}/api/v1/devices?limit=1", token)
    except urllib.error.URLError as error:
        raise Fail(f"no se pudo conectar con {base}: {error.reason}") from None
    if read == 401:
        print(f"✗ {var}: 401. Netwatch no conoce este token: ¿lo ha leído? ({APPLY})")
        return 1
    if read == 403:
        # Solo el rol agent tiene prohibido leer. Sin efectos: el id no es el del token.
        probe = json.dumps({"agent_id": "netwatch-token-check", "site_id": "check"})
        sent = http_status(f"{base}/api/v1/agents/heartbeat", token, "POST", probe.encode())
        if sent == 404:
            print(f"✗ {var}: rol agent, pero {base} no recoge datos de agentes (collector.enabled)")
            return 1
        print(f"✓ {var}: aceptado por {base}. Rol: agent (solo envía a /api/v1/agents/*)")
        return 0
    if read != 200:
        print(f"✗ {var}: respuesta inesperada HTTP {read} en /api/v1/devices")
        return 1
    # Sin efectos: la transición se autoriza antes de buscar el incidente.
    write = http_status(
        f"{base}/api/v1/incidents/netwatch-token-check/acknowledge",
        token,
        "POST",
        json.dumps({}).encode(),
    )
    role = {404: "operator o administrator (lectura y escritura)", 403: "viewer (solo lectura)"}
    print(f"✓ {var}: aceptado por {base}. Rol: {role.get(write, f'desconocido (HTTP {write})')}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="api_token.py",
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--config", type=Path, default=ROOT / "config.yaml",
                        help="configuración de Netwatch (por defecto config.yaml en la raíz)")
    parser.add_argument("--env-file", type=Path, default=ROOT / ".env",
                        help="archivo de secretos (por defecto .env en la raíz)")
    sub = parser.add_subparsers(dest="command", required=True)

    create = sub.add_parser("create", help="genera, guarda y registra un token")
    create.add_argument("name")
    create.add_argument("--role", choices=sorted(ROLES), default="viewer",
                        help="rol (por defecto viewer, el mínimo)")
    create.add_argument("--username", help="nombre en logs y auditoría (por defecto NOMBRE)")
    create.add_argument("--site", help="con --role agent, su sitio: el de upstream.site_id")
    create.add_argument("--quiet", action="store_true", help="no imprime el valor")
    create.set_defaults(func=cmd_create)

    sub.add_parser("list", help="lista los tokens registrados").set_defaults(func=cmd_list)

    rotate = sub.add_parser("rotate", help="cambia el valor del token")
    rotate.add_argument("name")
    rotate.add_argument("--quiet", action="store_true", help="no imprime el valor")
    rotate.set_defaults(func=cmd_rotate)

    revoke = sub.add_parser("revoke", help="elimina el token")
    revoke.add_argument("name")
    revoke.add_argument("--yes", action="store_true", help="no pide confirmación")
    revoke.set_defaults(func=cmd_revoke)

    verify = sub.add_parser("verify", help="comprueba el token contra Netwatch")
    verify.add_argument("name")
    verify.add_argument("--url", default=os.environ.get("NETWATCH_URL", "http://127.0.0.1:8080"))
    verify.set_defaults(func=cmd_verify)
    return parser


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        # Redirigida, la salida de Windows no siempre tiene «✓»
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="replace")
    args = build_parser().parse_args(argv)
    args.config = args.config.resolve()
    args.env_file = args.env_file.resolve()
    try:
        return args.func(args)
    except Fail as error:
        print(f"ERROR: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
