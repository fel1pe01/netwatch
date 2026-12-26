"""Tests de scripts/backup_stack.sh y scripts/restore_stack.sh sin Docker.

Ejecutar desde la raíz: python3 -m unittest discover -s tests -p '*_test.py' -v
El comando docker es uno de mentira que trata los volúmenes como directorios y ejecuta aquí
lo que los scripts ejecutan en el contenedor auxiliar. Con un Docker de verdad lo prueba
scripts/compose_smoke.sh.
"""

import json
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FAKE_DOCKER = r'''#!/usr/bin/env python3
import json, os, re, shutil, subprocess, sys
from pathlib import Path

STATE = Path(os.environ["FAKE_DOCKER"])
MOUNTS = json.loads((STATE / "mounts.json").read_text())
verb, *args = sys.argv[1:]
with open(STATE / "log", "a") as log:
    log.write(f"{verb} {args[0] if verb != 'run' else ''}".strip() + "\n")

if verb == "ps":
    print(next(a for a in args if "service=" in a).rsplit("=", 1)[1])
elif verb == "inspect":
    where = re.search(r'Destination "([^"]+)"', args[1])[1]
    print(MOUNTS[args[2]] if where in ("/data", "/prometheus", "/var/lib/grafana") else "")
elif verb == "run":
    mounts = {}
    while args[0].startswith("-"):
        if args.pop(0) == "-v":
            source, target = args.pop(0).split(":")[:2]
            mounts[target] = source if source.startswith("/") else str(STATE / "volumes" / source)
    inside = re.compile(r"(?<![\w./-])(" + "|".join(mounts) + r")(?![\w-])")
    command = [inside.sub(lambda m: mounts[m[1]], word) for word in args[1:]]
    sys.exit(subprocess.run(command).returncode)
elif verb == "exec":
    command = " ".join(args)
    if "tsdb/snapshot" in command:
        if (STATE / "no-snapshots").exists():
            sys.exit(1)
        prometheus = STATE / "volumes" / MOUNTS["prometheus"]
        shutil.copytree(prometheus / "block", prometheus / "snapshots" / "S1" / "block")
        print('{"status":"success","data":{"name":"S1"}}')
    elif "--post-file" in command:
        with open(STATE / "posted", "a") as posted:
            posted.write(sys.stdin.read() + "\n")
    elif "silences" in command:
        print((STATE / "silences.json").read_text())
'''


def silence(name, state, ends):
    return {
        "id": name, "status": {"state": state}, "startsAt": "2026-01-01T00:00:00Z",
        "endsAt": ends, "createdBy": "ana", "comment": "",
        "matchers": [{"name": "alertname", "value": name, "isRegex": False}],
    }


@unittest.skipUnless(sys.platform == "linux", "lo del contenedor, que aquí se ejecuta fuera, es de Linux")
class StackBackup(unittest.TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp(prefix="backup-stack-test-"))
        self.addCleanup(shutil.rmtree, self.dir, ignore_errors=True)
        self.out = self.dir / "out"
        self.state = self.dir / "docker"
        (self.dir / "bin").mkdir()
        docker = self.dir / "bin" / "docker"
        docker.write_text(FAKE_DOCKER)
        docker.chmod(0o755)
        services = ("netwatch", "prometheus", "grafana")
        self.volumes = {s: self.state / "volumes" / f"vol-{s}" for s in services}
        for volume in self.volumes.values():
            volume.mkdir(parents=True)
        self.write("mounts.json", json.dumps({s: f"vol-{s}" for s in services}))
        self.write("silences.json", json.dumps([
            silence("lasts", "active", "2999-01-01T00:00:00Z"),
            silence("ends-before-the-restore", "active", "2026-01-02T00:00:00Z"),
            silence("was-over", "expired", "2999-01-01T00:00:00Z"),
        ]))
        self.set_data("before")
        self.passphrase = self.secret("pass", "la frase de la prueba")

    def write(self, name, text):
        (self.state / name).write_text(text)

    def secret(self, name, text):
        path = self.dir / name
        path.write_text(text + "\n")
        path.chmod(0o600)
        return path

    def set_data(self, value):
        """Lo mismo en los tres volúmenes, en vez de lo que hubiera."""
        for volume in self.volumes.values():
            shutil.rmtree(volume)
            volume.mkdir()
        with sqlite3.connect(self.volumes["netwatch"] / "netwatch.sqlite") as db:
            db.execute("CREATE TABLE data (value TEXT)")
            db.execute("INSERT INTO data VALUES (?)", (value,))
        (self.volumes["prometheus"] / "block").mkdir()
        (self.volumes["prometheus"] / "block" / "chunk").write_text(value)
        (self.volumes["prometheus"] / "wal").write_text(value)
        (self.volumes["grafana"] / "grafana.db").write_text(value)

    def data(self):
        with sqlite3.connect(self.volumes["netwatch"] / "netwatch.sqlite") as db:
            row = db.execute("SELECT value FROM data").fetchone()
        return [
            row[0],
            (self.volumes["prometheus"] / "block" / "chunk").read_text(),
            (self.volumes["grafana"] / "grafana.db").read_text(),
        ]

    def script(self, name, *args, ok=True):
        env = {k: v for k, v in os.environ.items() if k != "BACKUP_PASSPHRASE_FILE"}
        env["PATH"] = f"{self.dir / 'bin'}:{env['PATH']}"
        env["FAKE_DOCKER"] = str(self.state)
        (self.state / "log").write_text("")
        result = subprocess.run(
            [str(ROOT / "scripts" / name), *map(str, args)],
            capture_output=True, text=True, env=env, stdin=subprocess.DEVNULL,
        )
        told = result.stdout + result.stderr
        self.assertEqual(result.returncode == 0, ok, told)
        self.log = (self.state / "log").read_text().splitlines()
        return result.stdout.strip().splitlines()[-1] if ok else told

    def backup(self, *args):
        return Path(self.script("backup_stack.sh", "--out", self.out, *args))

    def check_round_trip(self, *args):
        made = self.backup(*args)
        for service in ("netwatch", "grafana"):
            self.assertLess(self.log.index(f"pause {service}"), self.log.index(f"unpause {service}"))
        self.assertFalse(list((self.volumes["prometheus"] / "snapshots").iterdir()))
        self.set_data("after")
        self.script("restore_stack.sh", made, "--force", *args)
        self.assertEqual(self.data(), ["before"] * 3)
        self.assertFalse((self.volumes["prometheus"] / "wal").exists(), "no era del snapshot")
        for service in self.volumes:
            self.assertLess(self.log.index(f"stop {service}"), self.log.index(f"start {service}"))
        posted = (self.state / "posted").read_text().splitlines()
        self.assertEqual([json.loads(p)["matchers"][0]["value"] for p in posted], ["lasts"])
        return made

    def test_what_is_backed_up_comes_back(self):
        made = self.check_round_trip()
        self.assertEqual(sorted(p.name.split("-")[0] for p in made.iterdir()), [
            "MANIFEST.json", "alertmanager", "grafana.tar.gz", "netwatch", "prometheus.tar.gz",
        ])
        self.assertEqual(made.stat().st_mode & 0o777, 0o700, "tiene los usuarios de Grafana")

    def test_a_backup_that_fails_halfway_does_not_replace_a_good_one(self):
        good = self.out / "stack-20000101T000000Z"
        good.mkdir(parents=True)
        self.write("no-snapshots", "")
        self.script("backup_stack.sh", "--out", self.out, "--keep", "1", ok=False)
        self.assertEqual(list(self.out.iterdir()), [good])

    def test_a_damaged_backup_is_refused_before_touching_anything(self):
        made = self.backup()
        self.script("restore_stack.sh", made, ok=False)
        with open(made / "grafana.tar.gz", "ab") as archive:
            archive.write(b"x")
        self.set_data("after")
        told = self.script("restore_stack.sh", made, "--force", ok=False)
        self.assertIn("sha256 no coincide para grafana.tar.gz", told)
        self.assertEqual(self.data(), ["after"] * 3)
        self.assertNotIn("stop netwatch", self.log)

    @unittest.skipUnless(shutil.which("gpg"), "falta gpg")
    def test_an_encrypted_backup_needs_its_passphrase(self):
        made = self.check_round_trip("--passphrase-file", self.passphrase)
        self.assertEqual(list(self.out.iterdir()), [made], "nada sin cifrar")
        self.assertTrue(made.name.endswith(".tar.gpg"), made)
        self.assertEqual(made.stat().st_mode & 0o777, 0o600)
        self.assertNotIn(b"MANIFEST", made.read_bytes())

        self.set_data("after")
        other = self.secret("other", "otra frase")
        for args in ([], ["--passphrase-file", other]):
            self.script("restore_stack.sh", made, "--force", *args, ok=False)
            self.assertEqual(self.log, [], "sin tocar el stack")
        self.assertEqual(self.data(), ["after"] * 3)

    @unittest.skipUnless(shutil.which("gpg"), "falta gpg")
    def test_what_nobody_encrypted_is_not_restored(self):
        """Lo puede hacer quien no sabe la frase, y gpg lo abre sin quejarse."""
        made = self.backup()
        home = self.dir / "gnupg"
        home.mkdir(mode=0o700)
        tar = self.dir / "forged.tar"
        forged = self.dir / "forged.tar.gpg"
        gpg = ["gpg", "--homedir", home, "--no-autostart", "--batch", "--quiet"]
        subprocess.run(["tar", "-C", self.out, "-cf", tar, made.name], check=True)
        subprocess.run([*gpg, "--output", forged, "--store", tar], check=True)
        self.set_data("after")
        args = [forged, "--force", "--passphrase-file", self.passphrase]
        self.assertIn("no está cifrado", self.script("restore_stack.sh", *args, ok=False))
        self.assertEqual((self.data(), self.log), (["after"] * 3, []))

    @unittest.skipUnless(shutil.which("gpg"), "falta gpg")
    def test_only_a_good_passphrase_file_encrypts(self):
        shared = self.secret("shared", "una frase")
        shared.chmod(0o640)
        for bad in (shared, self.secret("empty", ""), self.dir / "none"):
            self.script("backup_stack.sh", "--out", self.out, "--passphrase-file", bad, ok=False)
            self.assertEqual(self.log, [])
        self.assertFalse(self.out.exists())

    @unittest.skipUnless(shutil.which("gpg"), "falta gpg")
    def test_keep_counts_the_encrypted_ones_too(self):
        (self.out / "stack-20000101T000000Z").mkdir(parents=True)
        (self.out / "stack-20010101T000000Z.tar.gpg").touch()
        (self.out / "notes").mkdir()
        made = self.backup("--keep", "2", "--passphrase-file", self.passphrase)
        self.assertEqual(
            sorted(p.name for p in self.out.iterdir()),
            ["notes", "stack-20010101T000000Z.tar.gpg", made.name],
        )


if __name__ == "__main__":
    unittest.main()
