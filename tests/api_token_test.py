"""Tests de scripts/api_token.py.

Ejecutar desde la raíz: python3 -m unittest discover -s tests -p '*_test.py' -v
La prueba de extremo a extremo usa el binario release (target/release/netwatch o
NETWATCH_BIN) y se omite si no existe.
"""

import json
import os
import re
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "api_token.py"
WINDOWS = os.name == "nt"
RELEASE = ROOT / "target" / "release" / ("netwatch.exe" if WINDOWS else "netwatch")
BINARY = Path(os.environ.get("NETWATCH_BIN", RELEASE)).resolve()


def clean_env():
    env = dict(os.environ, PYTHONIOENCODING="utf-8")
    for key in list(env):
        if key.startswith("NETWATCH_") and key.endswith("_TOKEN"):
            del env[key]
    return env


class ApiTokenScript(unittest.TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp(prefix="api-token-test-"))
        self.config = self.dir / "config.yaml"
        self.env_file = self.dir / ".env"

    def tearDown(self):
        shutil.rmtree(self.dir, ignore_errors=True)

    def run_script(self, *args, ok=True):
        result = subprocess.run(
            [sys.executable, str(SCRIPT), "--config", str(self.config),
             "--env-file", str(self.env_file), *args],
            capture_output=True, text=True, encoding="utf-8", env=clean_env(),
            stdin=subprocess.DEVNULL,
        )
        if ok:
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        return result

    def env_value(self, var):
        for line in self.env_file.read_text(encoding="utf-8").splitlines():
            if line.startswith(var + "="):
                return line.split("=", 1)[1]
        return None

    def test_create_from_example_registers_reference_not_value(self):
        out = self.run_script("create", "grafana").stdout
        self.assertIn("Creado", out)  # copiado de config.example.yaml
        token = self.env_value("NETWATCH_GRAFANA_TOKEN")
        self.assertRegex(token, r"^nw_[A-Za-z0-9_-]{43}$")
        self.assertIn(token, out)
        config = self.config.read_text(encoding="utf-8")
        self.assertIn('  tokens:\n    "${NETWATCH_GRAFANA_TOKEN}":\n      username: "grafana"\n'
                      '      role: "viewer"\n      permissions: ["Read"]\n', config)
        self.assertNotIn(token, config)
        self.assertNotIn("tokens: {}", config)
        if not WINDOWS:
            self.assertEqual(stat.S_IMODE(self.env_file.stat().st_mode), 0o600)

    def test_second_token_and_roles(self):
        self.run_script("create", "grafana")
        self.run_script("create", "ops-team", "--role", "operator", "--username", "ana@ops")
        config = self.config.read_text(encoding="utf-8")
        self.assertIn('"${NETWATCH_OPS_TEAM_TOKEN}":\n      username: "ana@ops"\n'
                      '      role: "operator"\n      permissions: ["Read", "Write"]', config)
        self.assertIn('"${NETWATCH_GRAFANA_TOKEN}"', config)
        listing = self.run_script("list").stdout
        self.assertIn("NETWATCH_GRAFANA_TOKEN", listing)
        self.assertIn("ana@ops", listing)
        self.assertNotIn(self.env_value("NETWATCH_OPS_TEAM_TOKEN"), listing)

    def test_agent_tokens_only_send(self):
        out = self.run_script("create", "agent-madrid", "--role", "agent", "--site", "madrid").stdout
        self.assertIn('upstream.agent_id: "agent-madrid", upstream.site_id: "madrid"', out)
        self.assertIn("NETWATCH_UPSTREAM_TOKEN", out)
        self.assertIn('"${NETWATCH_AGENT_MADRID_TOKEN}":\n      username: "agent-madrid"\n'
                      '      role: "agent"\n      permissions: []\n      site_id: "madrid"\n',
                      self.config.read_text(encoding="utf-8"))
        self.assertIn(" agent (madrid) ", self.run_script("list").stdout)
        # El usuario es el agent_id, que no admite '@'
        for more, why in [
            (["--role", "agent", "--site", "x", "--username", "a@b"], "usuario no válido"),
            (["--role", "agent"], "falta --site"),
            (["--role", "agent", "--site", 'x"'], "sitio no válido"),
            (["--role", "agent", "--site", "x\n"], "sitio no válido"),
            (["--site", "x"], "--site es solo para --role agent"),
        ]:
            bad = self.run_script("create", "b", *more, ok=False)
            self.assertEqual(bad.returncode, 1)
            self.assertIn(why, bad.stderr)
            self.assertIsNone(self.env_value("NETWATCH_B_TOKEN"))

        # El de antes no lo dice
        text = self.config.read_text(encoding="utf-8").replace('      site_id: "madrid"\n', "")
        self.config.write_text(text, encoding="utf-8")
        self.assertIn(" agent (SIN SITIO) ", self.run_script("list").stdout)

    def test_existing_env_lines_are_preserved(self):
        self.env_file.write_text("TELEGRAM_CHAT_ID=-100123  # canal\nAPI_TOKEN='x'")
        os.chmod(self.env_file, 0o644)
        out = self.run_script("create", "grafana", "--quiet").stdout
        content = self.env_file.read_text(encoding="utf-8")
        self.assertTrue(content.startswith("TELEGRAM_CHAT_ID=-100123  # canal\nAPI_TOKEN='x'\n"))
        self.assertNotIn(self.env_value("NETWATCH_GRAFANA_TOKEN"), out)
        # En Windows esos números no dicen nada: quien lo ejecuta tiene que mirarlo
        self.assertEqual("0o600" in out, not WINDOWS)
        self.assertEqual("icacls" in out, WINDOWS)

    def test_duplicates_and_invalid_input_are_rejected(self):
        self.run_script("create", "grafana")
        files = lambda: [f.read_text(encoding="utf-8") for f in (self.config, self.env_file)]
        before = files()
        self.assertIn("ya está registrado", self.run_script("create", "grafana", ok=False).stderr)
        for args in (["create", "Bad Name"], ["create", "x", "--username", 'a"b'],
                     ["create", "x", "--role", "root"]):
            self.assertNotEqual(self.run_script(*args, ok=False).returncode, 0)
        self.assertEqual(before, files())

    def test_rotate_changes_only_the_value(self):
        self.run_script("create", "grafana")
        config_before = self.config.read_text(encoding="utf-8")
        old = self.env_value("NETWATCH_GRAFANA_TOKEN")
        self.run_script("rotate", "grafana")
        new = self.env_value("NETWATCH_GRAFANA_TOKEN")
        self.assertNotEqual(old, new)
        self.assertEqual(config_before, self.config.read_text(encoding="utf-8"))
        env_file = self.env_file.read_text(encoding="utf-8")
        self.assertEqual(env_file.count("NETWATCH_GRAFANA_TOKEN="), 1)
        self.assertNotEqual(self.run_script("rotate", "nope", ok=False).returncode, 0)

    def test_revoke_requires_confirmation_and_restores_empty_map(self):
        self.run_script("create", "grafana")
        self.assertIn("--yes", self.run_script("revoke", "grafana", ok=False).stderr)
        self.run_script("revoke", "grafana", "--yes")
        self.assertIn("  tokens: {}\n", self.config.read_text(encoding="utf-8"))
        self.assertIsNone(self.env_value("NETWATCH_GRAFANA_TOKEN"))
        self.assertIn("auth.tokens vacío", self.run_script("list").stdout)

    def test_revoke_keeps_other_entries_and_auth_keys(self):
        self.run_script("create", "a")
        self.run_script("create", "b", "--role", "operator")
        self.run_script("revoke", "a", "--yes")
        config = self.config.read_text(encoding="utf-8")
        self.assertNotIn("NETWATCH_A_TOKEN", config)
        self.assertIn('"${NETWATCH_B_TOKEN}"', config)
        self.assertIn('  public_paths:\n    - "/health"', config)

    def test_list_reports_missing_variable(self):
        self.run_script("create", "grafana")
        self.env_file.write_text("")
        self.assertIn("FALTA", self.run_script("list").stdout)


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


@unittest.skipUnless(BINARY.exists(), f"no existe {BINARY} (cargo build --release)")
class ApiTokenEndToEnd(unittest.TestCase):
    """Crea tokens con el script y los usa contra el binario real, que carga el
    .env del directorio de trabajo por sí mismo."""

    def test_tokens_work_against_real_server(self):
        work = Path(tempfile.mkdtemp(prefix="api-token-e2e-"))
        self.addCleanup(shutil.rmtree, work, True)
        # No migrations/ here: they are embedded in the binary.
        base = [sys.executable, str(SCRIPT), "--config", str(work / "config.yaml"),
                "--env-file", str(work / ".env")]
        for args in (["create", "viewer"], ["create", "ops", "--role", "operator"],
                     ["create", "agent-1", "--role", "agent", "--site", "lab"]):
            subprocess.run(base + args, check=True, capture_output=True, env=clean_env())
        config = work / "config.yaml"
        text = config.read_text(encoding="utf-8")
        self.assertEqual(text.count("collector:\n  enabled: false\n"), 1)
        config.write_text(text.replace("collector:\n  enabled: false\n",
                                       "collector:\n  enabled: true\n"), encoding="utf-8")

        port = free_port()
        env = clean_env()
        env.update(NETWATCH_LISTEN=f"127.0.0.1:{port}",
                   NETWATCH_STORAGE_PATH=str(work / "db.sqlite"))
        url = f"http://127.0.0.1:{port}"

        def start():
            server = subprocess.Popen([str(BINARY), "--config", "config.yaml"], cwd=work, env=env,
                                      stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            self.addCleanup(server.wait)
            self.addCleanup(server.terminate)
            for _ in range(60):
                try:
                    urllib.request.urlopen(url + "/health", timeout=1)
                    break
                except OSError:
                    self.assertIsNone(server.poll(), "Netwatch terminó al arrancar")
                    time.sleep(0.5)
            return server

        server = start()

        def verify(name):
            return subprocess.run(base + ["verify", name, "--url", url], capture_output=True,
                                  text=True, encoding="utf-8", env=clean_env())

        viewer = verify("viewer")
        self.assertEqual(viewer.returncode, 0, viewer.stdout + viewer.stderr)
        self.assertIn("viewer (solo lectura)", viewer.stdout)
        ops = verify("ops")
        self.assertEqual(ops.returncode, 0, ops.stdout + ops.stderr)
        self.assertIn("operator o administrator", ops.stdout)
        agent = verify("agent-1")
        self.assertEqual(agent.returncode, 0, agent.stdout + agent.stderr)
        self.assertIn("Rol: agent", agent.stdout)

        def status_of(token, path="/api/v1/devices", body=None):
            headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}
            data = None if body is None else json.dumps(body).encode()
            request = urllib.request.Request(url + path, data=data, headers=headers)
            try:
                with urllib.request.urlopen(request, timeout=5) as answer:
                    return answer.status
            except urllib.error.HTTPError as error:
                error.close()
                return error.code

        env_text = (work / ".env").read_text(encoding="utf-8")
        # El sitio del token es el que vale
        agent_token = re.search(r"^NETWATCH_AGENT_1_TOKEN=(.+)$", env_text, re.M).group(1)
        for site, status in [("other", 403), ("lab", 200)]:
            body = {"agent_id": "agent-1", "site_id": site}
            self.assertEqual(status_of(agent_token, "/api/v1/agents/register", body), status)

        # Tras rotar o revocar vale lo anterior, hasta que Netwatch lee el cambio
        revoked = re.search(r"^NETWATCH_VIEWER_TOKEN=(.+)$", env_text, re.M).group(1)
        for args in (["rotate", "ops"], ["revoke", "viewer", "--yes"]):
            subprocess.run(base + args, check=True, capture_output=True, env=clean_env())
        stale = verify("ops")
        self.assertEqual(stale.returncode, 1)
        self.assertIn("reinícialo", stale.stdout)
        self.assertEqual("pkill -HUP -x netwatch" in stale.stdout, not WINDOWS)
        self.assertEqual(status_of(revoked), 200)

        if WINDOWS:
            server.terminate()
            server.wait()
            start()
        else:
            server.send_signal(signal.SIGHUP)
        for _ in range(60):
            rotated = verify("ops")
            if rotated.returncode == 0:
                break
            time.sleep(0.5)
        self.assertIn("operator o administrator", rotated.stdout)
        self.assertEqual(status_of(revoked), 401)


if __name__ == "__main__":
    unittest.main()
