"""Tests de la configuración de Claude Code (.claude/, ver .claude/README.md).

Ejecutar desde la raíz: python3 -m unittest discover -s tests -p '*_test.py' -v
Evitan que los subagentes y las skills citen archivos que ya no existen y que verify.py deje de pedir
lo que pide la tabla «Cuándo está terminado» de CLAUDE.md.
"""

import contextlib
import importlib.util
import io
import json
import re
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
CLAUDE = ROOT / ".claude"
AGENTS = sorted((CLAUDE / "agents").glob("*.md"))
SKILLS = sorted((CLAUDE / "skills").glob("*/SKILL.md"))

spec = importlib.util.spec_from_file_location("verify", CLAUDE / "skills" / "verify-change" / "verify.py")
verify = importlib.util.module_from_spec(spec)
spec.loader.exec_module(verify)

CODE = {"fmt", "clippy", "test", "doc-test", "release"}


def frontmatter(path):
    """Los campos simples (clave: valor) de la cabecera."""
    header = re.match(r"---\n(.*?)\n---\n", path.read_text(encoding="utf-8"), re.S)
    return dict(re.findall(r"^([\w-]+): (.+)$", header.group(1), re.M)) if header else {}


def tracked_files():
    out = subprocess.run(["git", "ls-files", "-co", "--exclude-standard"], cwd=ROOT, check=True,
                         capture_output=True, text=True).stdout
    return set(out.split("\n"))


class Definitions(unittest.TestCase):
    def test_every_agent_and_skill_loads(self):
        self.assertTrue(AGENTS and SKILLS)
        for path in AGENTS + SKILLS:
            fields = frontmatter(path)
            with self.subTest(path=path.relative_to(ROOT)):
                self.assertEqual(fields.get("name"), path.stem if path in AGENTS else path.parent.name)
                # Claude Code corta a 1536 caracteres la descripción con la que decide si usarlo.
                self.assertTrue(0 < len(fields.get("description", "")) <= 1536)

    def test_reviewers_cannot_edit(self):
        for path in AGENTS:
            tools = set(frontmatter(path)["tools"].split(", "))
            self.assertLessEqual(tools, {"Read", "Grep", "Glob", "Bash"}, path.name)

    def test_skill_commands_match_their_permission(self):
        # Si no coinciden, comillas incluidas, la skill no arranca con los permisos por defecto.
        skill = (CLAUDE / "skills/verify-change/SKILL.md").read_text(encoding="utf-8")
        allowed = re.search(r"^allowed-tools: Bash\((.+) \*\)$", skill, re.M).group(1)
        commands = re.findall(r"`(python3 [^`]*verify\.py[^`]*)`", skill)
        self.assertEqual(len(commands), 3)
        for command in commands:
            self.assertTrue(command.startswith(allowed), command)

    def test_cited_files_exist(self):
        files = tracked_files()
        names = {Path(f).name for f in files}
        for path in [*CLAUDE.rglob("*.md"), ROOT / "CLAUDE.md"]:
            text = path.read_text(encoding="utf-8")
            if path.name == "CLAUDE.md":  # solo su sección sobre .claude/
                text = text.split("## Herramientas de Claude Code", 1)[1].split("\n## ", 1)[0]
            for cited in set(re.findall(r"`([\w./-]+\.(?:rs|py|sh|md|json|yaml|toml|txt|js))`", text)):
                with self.subTest(path=path.relative_to(ROOT), cited=cited):
                    cited = cited.removeprefix("./")
                    self.assertTrue(cited in files if "/" in cited else cited in names)

    def test_cited_functions_exist(self):
        source = "\n".join(p.read_text(encoding="utf-8") for p in (ROOT / "src").rglob("*.rs"))
        for name in ("resolve_and_validate", "agent_may_call", "create_private", "without_token",
                     "authorize", "touch", "connect_with_options"):
            with self.subTest(name=name):
                self.assertRegex(source, rf"\bfn {name}\b")
        self.assertIn('"retention_prune"', source)


class SecurityPatterns(unittest.TestCase):
    RULES = json.loads((CLAUDE / "security-patterns.json").read_text(encoding="utf-8"))["patterns"]
    CAUGHT = {
        "netwatch_outbound_traffic": "let s = TcpStream::connect(addr).await?;",
        "netwatch_subprocess": 'tokio::process::Command::new("ping")',
        "netwatch_dynamic_sql": "sqlx::query(AssertSqlSafe(sql.as_str()))",
        "netwatch_metric_labels": "CHECKS.with_label_values(&[proto, target.as_str()]).inc();",
        "netwatch_migration": "ALTER TABLE devices ADD COLUMN x TEXT;",
    }

    def test_each_rule_catches_its_case(self):
        self.assertEqual({r["rule_name"] for r in self.RULES}, set(self.CAUGHT))
        for rule in self.RULES:
            self.assertRegex(self.CAUGHT[rule["rule_name"]], rule["regex"])
            self.assertLessEqual(len(rule["reminder"].encode()), 1024, "el plugin corta el aviso a 1024 bytes")

    def test_metric_labels_in_use_are_accepted(self):
        regex = next(r["regex"] for r in self.RULES if r["rule_name"] == "netwatch_metric_labels")
        for path in (ROOT / "src").rglob("*.rs"):
            self.assertIsNone(re.search(regex, path.read_text(encoding="utf-8")), path.name)


class Plan(unittest.TestCase):
    def steps(self, *files):
        return set(verify.plan(list(files)))

    def test_table_of_claude_md(self):
        cases = {
            "src/slo.rs": CODE,
            "tests/slo_tests.rs": CODE,
            "web/app.js": CODE | {"web"},
            "scripts/api_token.py": {"scripts"},
            "src/api.rs": CODE | {"e2e"},
            "src/main.rs": CODE | {"e2e"},
            "src/topology_store.rs": CODE | {"e2e"},
            "src/flows.rs": CODE | {"e2e"},  # registra métricas
            "src/storage.rs": CODE | {"backup", "e2e"},  # también registra métricas
            "migrations/20270101000000_new.sql": CODE | {"backup"},
            "scripts/restore.sh": {"backup"},
            "compose.yaml": {"test", "promtool", "compose"},
            "prometheus/rules/x.yml": {"test", "promtool", "compose"},
            "grafana/dashboards/x.json": {"test", "compose"},
            "alertmanager/start.sh": {"scripts", "promtool", "compose"},
            "scripts/check_observability.sh": {"promtool"},
            "scripts/backup_stack.sh": {"scripts", "compose"},
            "scripts/backup_crypto.sh": {"scripts", "backup", "compose"},
            "scripts/release_version.sh": {"scripts"},
            ".github/workflows/release.yml": {"scripts", "actionlint"},
            "docs/ROADMAP.md": {"scripts"},
            "Dockerfile": {"scripts", "image"},
            "config.example.yaml": {"test"},
            "Cargo.lock": CODE | {"scripts", "deny", "audit"},
            ".cargo/audit.toml": {"deny", "audit"},
            ".gitleaks.toml": {"secrets"},
            "scripts/check_secrets.sh": {"scripts", "secrets"},
            "docs/API.md": set(),
        }
        for file, expected in cases.items():
            with self.subTest(file=file):
                self.assertEqual(self.steps(file), expected)

    def test_e2e_never_runs_on_an_old_binary(self):
        self.assertEqual(self.steps("scripts/e2e_smoke.sh"), {"release", "e2e"})

    def test_files_without_a_check_are_reported(self):
        self.assertEqual(verify.uncovered(["src/slo.rs", "docs/API.md", "deny.sh"]), ["deny.sh"])

    def test_commands_are_those_of_claude_md_and_ci(self):
        documented = (ROOT / "CLAUDE.md").read_text() + (ROOT / ".github/workflows/ci.yml").read_text()
        for name, command, _ in verify.CHECKS:
            with self.subTest(name=name):
                self.assertIn(command, documented)


class Results(unittest.TestCase):
    def test_totals_add_up_every_binary(self):
        log = ("test a ... ok\ntest result: ok. 12 passed; 0 failed; 1 ignored; 0 measured\n"
               "test result: FAILED. 3 passed; 2 failed; 0 ignored; 0 measured\n")
        self.assertEqual(verify.totals(log), "passed=15 failed=2 ignored=1")
        self.assertEqual(verify.totals("error: could not compile"), "")

    def test_what_did_not_run_is_not_a_pass(self):
        ok, bad, skipped = {"status": "OK"}, {"status": "FALLO"}, {"status": "NO VERIFICADO"}
        self.assertEqual(verify.exit_code(["fmt"], {"fmt": ok}), 0)
        self.assertEqual(verify.exit_code(["fmt", "e2e"], {"fmt": ok}), 3)
        self.assertEqual(verify.exit_code(["fmt", "e2e"], {"fmt": ok, "e2e": skipped}), 3)
        self.assertEqual(verify.exit_code(["fmt", "e2e"], {"fmt": bad, "e2e": skipped}), 1)

    def test_what_is_skipped_is_not_run_and_says_why(self):
        checks = [("fmt", "true", ""), ("compose", "touch it-ran; false", "")]
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            mine = {"ROOT": out, "OUT": out, "STATE": out / "results.json", "CHECKS": checks, "tree_id": lambda: "tree"}
            with mock.patch.multiple(verify, **mine), contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(verify.run(["fmt", "compose"], {"compose": "no cabe"}), 3)
                results = verify.load("tree")
            self.assertFalse((out / "it-ran").exists())
        self.assertEqual(results["fmt"]["status"], "OK")
        self.assertEqual((results["compose"]["status"], results["compose"]["detail"]), ("NO VERIFICADO", "no cabe"))


if __name__ == "__main__":
    unittest.main()
