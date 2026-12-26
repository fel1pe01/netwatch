"""docs/ROADMAP.md: each objective names tests that exist."""

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OBJECTIVES = 16
DEFINITION = {
    ".rs": r"#\[(?:tokio::)?test[^\n]*\]\n(?:    )?(?:async )?fn {}\(",
    ".py": r"\n    def {}\(",
    ".cjs": r"\ntest\(\"{}\"",
}


def exists(test):
    """Whether a test (`file::name`, or a script that checks something) is there."""
    path, _, name = test.partition("::")
    file = ROOT / path
    if not file.is_file():
        return False
    name = re.escape(name.split("::")[-1])
    return not name or bool(re.search(DEFINITION[file.suffix].format(name), file.read_text(encoding="utf-8")))


class Roadmap(unittest.TestCase):
    def setUp(self):
        text = (ROOT / "docs" / "ROADMAP.md").read_text(encoding="utf-8")
        parts = re.split(r"^## Objective (\d+): .*$", text, flags=re.M)
        self.text = text
        self.objectives = {int(n): body for n, body in zip(parts[1::2], parts[2::2])}

    def test_every_objective_names_tests_that_exist(self):
        self.assertEqual(sorted(self.objectives), list(range(1, OBJECTIVES + 1)))
        for number, body in self.objectives.items():
            line = re.search(r"^\*\*Tests:\*\* (.+)$", body, re.M)
            with self.subTest(objective=number):
                self.assertTrue(line, "it has no line **Tests:**")
                tests = re.findall(r"`([^`]+)`", line[1])
                self.assertTrue(any("::" in test for test in tests))
                self.assertEqual([test for test in tests if not exists(test)], [])

    def test_the_tests_that_the_criteria_cite_exist(self):
        cited = re.findall(r"`((?:tests|src)/[\w./-]+::[\w:]+)`", self.text)
        self.assertGreater(len(cited), OBJECTIVES)
        self.assertEqual([test for test in cited if not exists(test)], [])

    def test_every_objective_is_in_a_phase(self):
        rows = re.findall(r"^\| P\d \| [^|]+ \| ([\d, ]+) \|", self.text, re.M)
        phases = sorted(int(n) for row in rows for n in row.split(","))
        self.assertEqual(phases, list(range(1, OBJECTIVES + 1)))


if __name__ == "__main__":
    unittest.main()
