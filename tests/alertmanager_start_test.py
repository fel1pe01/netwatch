"""`alertmanager/start.sh`: con qué token avisa a Netwatch, y quién dice por Telegram que está caído.

Se ejecuta con un `alertmanager` de mentira que enseña cómo lo arrancan. Que el auténtico entienda
la configuración lo comprueba `scripts/check_observability.sh`; que el mensaje llega,
`scripts/compose_smoke.sh`.
"""

import os
import pathlib
import re
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
START = ROOT / "alertmanager" / "start.sh"
CONFIG = ROOT / "alertmanager" / "alertmanager.yml"
TOKEN = "123456:not-a-real-token"
OPERATOR = "nw_not-a-real~token/+=="


@unittest.skipUnless(sys.platform == "linux", "se ejecuta en un contenedor de Linux")
class AlertmanagerStart(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.work = pathlib.Path(self.tmp.name)
        fake = self.work / "alertmanager"
        fake.write_text('#!/bin/sh\nprintf "%s\\n" "$@" >"$SEEN"\nprintf "%s" "${SAYS:-}" >&2\n')
        fake.chmod(0o755)

    def start(self, **env):
        """La configuración con la que arranca Alertmanager, y lo que queda en el log."""
        seen = self.work / "arguments"
        done = subprocess.run(
            ["sh", str(START), "--storage.path=/alertmanager"],
            env={
                "PATH": f"{self.work}:{os.environ['PATH']}",
                "TMPDIR": str(self.work),
                "ALERTMANAGER_CONFIG": str(CONFIG),
                "SEEN": str(seen),
                **env,
            },
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(done.stdout, "")
        first, *others = seen.read_text().splitlines()
        self.assertEqual(others, ["--storage.path=/alertmanager"])
        self.assertTrue(first.startswith("--config.file="), first)
        return pathlib.Path(first.partition("=")[2]), done.stderr

    def test_with_the_credentials_it_tells_that_netwatch_is_down(self):
        for chat, api, called in [
            ("-1001234", "", "https://api.telegram.org"),
            ("4242", "http://telegram-mock:8081/", "http://telegram-mock:8081"),
        ]:
            used, log = self.start(TELEGRAM_BOT_TOKEN=TOKEN, TELEGRAM_CHAT_ID=chat, TELEGRAM_API_BASE_URL=api)
            text = used.read_text()
            self.assertEqual(self.about_telegram(log), "")
            self.assertNotRegex(text, r"(?m)^ *#telegram#")
            self.assertNotIn("${T", text)
            self.assertIn(f"api_url: '{called}'\n", text)
            self.assertIn(f"chat_id: {chat}\n", text)
            # El token va en un archivo que solo lee quien ejecuta Alertmanager
            self.assertNotIn(TOKEN, text)
            token = pathlib.Path(re.search(r"bot_token_file: '(.*)'", text)[1])
            self.assertEqual(token.read_text(), TOKEN)
            for private in (token, used):
                self.assertEqual(stat.S_IMODE(private.stat().st_mode), 0o600)
            # La ruta va antes que la de las alertas críticas, que también la cumple
            self.assertLess(text.index("alertname: NetwatchDown"), text.index("severity: critical"))

    def test_the_token_stays_out_of_the_log(self):
        """Lo que escribe Alertmanager cuando no puede conectar con Telegram."""
        said = 'level=warn err="telebot: Post \\"https://api.telegram.org/bot%s/sendMessage\\": EOF"\nlevel=info\n'
        _, log = self.start(
            TELEGRAM_BOT_TOKEN=TOKEN, TELEGRAM_CHAT_ID="4242", NETWATCH_ALERTMANAGER_TOKEN=OPERATOR, SAYS=said % TOKEN
        )
        self.assertEqual(log, said % "***")

    def test_netwatch_gets_its_token_in_every_alert(self):
        """Con las credenciales del bot y sin ellas: son dos cosas aparte."""
        for bot in ({}, {"TELEGRAM_BOT_TOKEN": TOKEN, "TELEGRAM_CHAT_ID": "4242"}):
            with self.subTest(bot):
                used, log = self.start(NETWATCH_ALERTMANAGER_TOKEN=OPERATOR, **bot)
                text = used.read_text()
                self.assertEqual("telegram_configs" in re.sub(r"(?m)^ *#.*$", "", text), bool(bot))
                self.assertNotIn(OPERATOR, text + log)
                token = pathlib.Path(re.search(r"(?m)^ {12}credentials_file: '(.*)'$", text)[1])
                self.assertEqual(token.read_text(), OPERATOR)
                for private in (token, used):
                    self.assertEqual(stat.S_IMODE(private.stat().st_mode), 0o600)
                # Todos los que avisan a Netwatch lo hacen con lo mismo
                self.assertEqual(text.count("/api/v1/alerts/webhook'"), 1)
                self.assertEqual(text.count("webhook_configs: *netwatch\n"), 3)

    def test_without_that_token_nothing_is_said_to_be_one(self):
        for given, reason in [("", "is not set"), ("two\nlines", "is not a token"), ("a'b", "is not a token")]:
            with self.subTest(given):
                used, log = self.start(NETWATCH_ALERTMANAGER_TOKEN=given)
                self.assertEqual(used, CONFIG)
                self.assertIn(f"NETWATCH_ALERTMANAGER_TOKEN {reason}", log)
                self.assertFalse(given and given in log, log)

    @staticmethod
    def about_telegram(log):
        return "".join(line for line in log.splitlines(True) if "NETWATCH_ALERTMANAGER_TOKEN" not in line)

    def run_as_a_container(self, alertmanager):
        """El proceso, con el log en un archivo: al acabar él, acaba el contenedor con todo lo demás."""
        (self.work / "alertmanager").write_text(f"#!/bin/sh\n{alertmanager}\n")
        log = self.work / "log"
        with log.open("w") as said:
            process = subprocess.Popen(
                ["sh", str(START)],
                env={
                    "PATH": f"{self.work}:{os.environ['PATH']}",
                    "TMPDIR": str(self.work),
                    "ALERTMANAGER_CONFIG": str(CONFIG),
                    "TELEGRAM_BOT_TOKEN": TOKEN,
                    "TELEGRAM_CHAT_ID": "4242",
                    "NETWATCH_ALERTMANAGER_TOKEN": OPERATOR,
                },
                stderr=said,
            )
        self.addCleanup(process.wait)
        self.addCleanup(process.kill)
        return process, log

    def wait_until(self, happens, otherwise):
        deadline = time.monotonic() + 30
        while not happens():
            self.assertLess(time.monotonic(), deadline, otherwise)
            time.sleep(0.01)

    def test_why_it_ends_reaches_the_log(self):
        """Aunque el filtro vaya despacio, y aunque Docker pida algo cuando Alertmanager ya ha acabado."""
        pid, go = self.work / "pid", self.work / "go"
        awk = self.work / "awk"
        awk.write_text(f'#!/bin/sh\nwhile [ ! -e {go} ]; do sleep 0.02; done\nexec {shutil.which("awk")} "$@"\n')
        awk.chmod(0o755)
        for asked in (None, signal.SIGTERM, signal.SIGHUP):
            with self.subTest(asked=asked):
                for left in (pid, go):
                    left.unlink(missing_ok=True)
                process, log = self.run_as_a_container(
                    f'echo "level=error msg=wrong" >&2; echo $$ >{pid}.new; mv {pid}.new {pid}; exit 3'
                )
                self.wait_until(pid.exists, "Alertmanager no arranca")
                self.wait_until(lambda: not pathlib.Path("/proc", pid.read_text().strip()).exists(), "no acaba")
                if asked:
                    process.send_signal(asked)
                self.assertIsNone(process.poll())
                go.touch()
                self.assertEqual(process.wait(timeout=30), 3)
                self.assertEqual(log.read_text(), "level=error msg=wrong\n")

    def test_the_signals_of_docker_reach_it(self):
        process, log = self.run_as_a_container(
            """trap 'echo reload' HUP
               trap 'echo stopped; exit 0' TERM
               echo ready
               while :; do sleep 0.05; done"""
        )
        for asked, said in [(None, "ready\n"), (signal.SIGHUP, "reload\n"), (signal.SIGTERM, "stopped\n")]:
            if asked:
                process.send_signal(asked)
            self.wait_until(lambda: log.read_text().endswith(said), f"no dice {said!r}")
        self.assertEqual(process.wait(timeout=30), 0)

    def test_without_them_the_configuration_is_the_one_that_is_written(self):
        both = {"TELEGRAM_BOT_TOKEN": TOKEN, "TELEGRAM_CHAT_ID": "4242"}
        for env, reason in [
            ({}, "are not set"),
            ({"TELEGRAM_BOT_TOKEN": TOKEN}, "are not set"),
            ({**both, "NETWATCH_DOWN_TELEGRAM": "false"}, "NETWATCH_DOWN_TELEGRAM=false"),
            ({**both, "TELEGRAM_CHAT_ID": "@canal"}, "the number of the chat"),
            ({**both, "TELEGRAM_CHAT_ID": "1\nroute: {}"}, "the number of the chat"),
            ({**both, "TELEGRAM_API_BASE_URL": "http://a' b"}, "is not an address"),
            ({**both, "TELEGRAM_API_BASE_URL": "http://a|b"}, "is not an address"),
        ]:
            with self.subTest(env):
                used, log = self.start(**env)
                self.assertEqual(used, CONFIG)
                self.assertIn(reason, log)
                self.assertNotIn(TOKEN, log)

    def test_compose_starts_it_with_what_it_needs(self):
        compose = (ROOT / "compose.yaml").read_text()
        # Los dos lo cogen del mismo sitio
        self.assertEqual(compose.count("- NETWATCH_ALERTMANAGER_TOKEN=${NETWATCH_ALERTMANAGER_TOKEN:-}\n"), 2)
        service = re.search(r"\n  alertmanager:\n(.*?)\n  \w", compose, re.S)[1]
        for needed in (
            'entrypoint: ["/bin/sh", "/etc/alertmanager/start.sh"]',
            "./alertmanager/start.sh:/etc/alertmanager/start.sh:ro",
            "- /tmp",
            "TELEGRAM_BOT_TOKEN=${TELEGRAM_BOT_TOKEN:-}",
            "TELEGRAM_CHAT_ID=${TELEGRAM_CHAT_ID:-}",
            "NETWATCH_ALERTMANAGER_TOKEN=${NETWATCH_ALERTMANAGER_TOKEN:-}",
            # No tiene contraseña, y por ahí se puede escribir en el chat o callar el aviso
            '- "${ALERTMANAGER_BIND:-127.0.0.1}:${ALERTMANAGER_PORT:-9093}:9093"',
        ):
            self.assertIn(needed, service)
        # Lo pone start.sh, y Alertmanager no lo admite dos veces
        self.assertNotIn("--config.file", service)


if __name__ == "__main__":
    unittest.main()
