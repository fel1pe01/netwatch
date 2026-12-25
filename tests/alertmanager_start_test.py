"""`alertmanager/start.sh`: quién avisa por Telegram de que Netwatch está caído.

Se ejecuta con un `alertmanager` de mentira que enseña cómo lo arrancan. Que el auténtico entienda
la configuración lo comprueba `scripts/check_observability.sh`; que el mensaje llega,
`scripts/compose_smoke.sh`.
"""

import os
import pathlib
import re
import stat
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
START = ROOT / "alertmanager" / "start.sh"
CONFIG = ROOT / "alertmanager" / "alertmanager.yml"
TOKEN = "123456:not-a-real-token"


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
            self.assertEqual(log, "")
            self.assertNotRegex(text, r"(?m)^ *#telegram#")
            self.assertNotIn("${", text)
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
        _, log = self.start(TELEGRAM_BOT_TOKEN=TOKEN, TELEGRAM_CHAT_ID="4242", SAYS=said % TOKEN)
        self.assertEqual(log, said % "***")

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
        service = re.search(r"\n  alertmanager:\n(.*?)\n  \w", compose, re.S)[1]
        for needed in (
            'entrypoint: ["/bin/sh", "/etc/alertmanager/start.sh"]',
            "./alertmanager/start.sh:/etc/alertmanager/start.sh:ro",
            "- /tmp",
            "TELEGRAM_BOT_TOKEN=${TELEGRAM_BOT_TOKEN:-}",
            "TELEGRAM_CHAT_ID=${TELEGRAM_CHAT_ID:-}",
            # No tiene contraseña, y por ahí se puede escribir en el chat o callar el aviso
            '- "${ALERTMANAGER_BIND:-127.0.0.1}:${ALERTMANAGER_PORT:-9093}:9093"',
        ):
            self.assertIn(needed, service)
        # Lo pone start.sh, y Alertmanager no lo admite dos veces
        self.assertNotIn("--config.file", service)


if __name__ == "__main__":
    unittest.main()
