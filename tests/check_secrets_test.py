"""`scripts/check_secrets.sh` only says yes when gitleaks has read the commits.

The command docker is a fake one, that says what gitleaks 8.30.1 says in each case. The CI runs the
real one.
"""

import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parent.parent / "scripts" / "check_secrets.sh"
FAKE_DOCKER = """#!/usr/bin/env bash
cat "$(dirname "$0")/says" >&2
exit "$(cat "$(dirname "$0")/code")"
"""


def git(folder, *arguments):
    who = ["-c", "user.name=test", "-c", "user.email=test@example.com"]
    subprocess.run(["git", *who, *arguments], cwd=folder, check=True, capture_output=True, timeout=30)


class CheckSecrets(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.repository = self.root / "repository"
        (self.repository / "scripts").mkdir(parents=True)
        shutil.copy(SCRIPT, self.repository / "scripts")
        git(self.repository, "init", "-q")
        git(self.repository, "add", ".")
        git(self.repository, "commit", "-q", "-m", "one")
        git(self.repository, "commit", "-q", "--allow-empty", "-m", "two")
        self.bin = self.root / "bin"
        self.bin.mkdir()
        (self.bin / "docker").write_text(FAKE_DOCKER, encoding="utf-8")
        (self.bin / "docker").chmod(0o755)

    def check(self, says, code=0, repository=None):
        (self.bin / "says").write_text(says, encoding="utf-8")
        (self.bin / "code").write_text(str(code), encoding="utf-8")
        return subprocess.run(
            ["bash", str((repository or self.repository) / "scripts" / "check_secrets.sh")],
            env={**os.environ, "PATH": f"{self.bin}{os.pathsep}{os.environ['PATH']}"},
            capture_output=True,
            encoding="utf-8",
            timeout=30,
        )

    def test_a_repository_without_secrets(self):
        done = self.check("12:58PM INF 216 commits scanned.\n12:58PM INF no leaks found\n")
        self.assertEqual((done.returncode, done.stderr), (0, ""))
        self.assertIn("216 commits scanned", done.stdout)

    def test_a_secret(self):
        done = self.check("RuleID:      github-pat\n12:59PM INF 3 commits scanned.\n12:59PM WRN leaks found: 1\n", 1)
        self.assertEqual(done.returncode, 1)
        self.assertIn("github-pat", done.stdout)

    def test_what_it_could_not_read_is_not_clean(self):
        for says in (
            "1:00PM ERR [git] fatal: not a git repository\n1:00PM INF 0 commits scanned.\n1:00PM INF no leaks found\n",
            '1:00PM ERR error="stderr is not empty"\n1:00PM INF 7 commits scanned.\n1:00PM INF no leaks found\n',
            "1:00PM INF 0 commits scanned.\n1:00PM INF no leaks found\n",
            "",
        ):
            with self.subTest(says=says):
                done = self.check(says)
                self.assertEqual(done.returncode, 1)
                self.assertIn("could not read every commit", done.stderr)

    def test_a_clone_without_its_history(self):
        shallow = self.root / "shallow"
        git(self.root, "clone", "-q", "--depth", "1", self.repository.as_uri(), str(shallow))
        done = self.check("1:00PM INF 1 commits scanned.\n1:00PM INF no leaks found\n", repository=shallow)
        self.assertEqual((done.returncode, done.stdout), (1, ""))
        self.assertIn("does not have every commit", done.stderr)


if __name__ == "__main__":
    unittest.main()
