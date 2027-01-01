"""`scripts/ci_run.py`: qué falló, en la página de la ejecución y sin leer su log."""

import pathlib
import subprocess
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "ci_run.py"

CARGO_TEST = """\
\x1b[1m\x1b[92m     Running\x1b[0m tests/one.rs
test ok ... ok
test mod::first ... FAILED
test second ... FAILED

failures:

---- mod::first stdout ----

thread 'mod::first' (77) panicked at tests/one.rs:7:5:
assertion `left == right` failed: 100%, or
  left: 1
 right: 2
note: run with `RUST_BACKTRACE=1` environment variable to display a backtrace

---- second stdout ----
no

failures:
    mod::first
    second

test result: FAILED. 1 passed; 2 failed; 0 ignored
\x1b[1m\x1b[92m     Running\x1b[0m tests/two.rs

failures:

---- third stdout ----
nor this

failures:
    third
"""

NODE_TEST = """\
TAP version 13
# Subtest: goes well
ok 1 - goes well
  ---
  duration_ms: 0.48
  ...
# Subtest: the first one: with, commas
not ok 2 - the first one: with, commas
  ---
  duration_ms: 1635.4337
  error: |-
    Expected values to be strictly equal:

    false !== true

  stack: |-
    TestContext.<anonymous> (/tests/web_ui.test.cjs:1106:10)
  ...
# Subtest: the second one
not ok 3 - the second one
  ---
  error: 'locator.click: Timeout 30000ms exceeded.'
  ...
# Subtest: the last one
ok 4 - the last one
  ---
  duration_ms: 2.11
  ...
1..4
# fail 2
"""


class CiRun(unittest.TestCase):
    def run_it(self, says, code):
        """La salida y el código al ejecutar algo que dice eso y acaba con ese código."""
        program = f"import sys; sys.stdout.buffer.write(sys.stdin.buffer.read()); sys.exit({code})"
        done = subprocess.run(
            [sys.executable, str(SCRIPT), sys.executable, "-c", program],
            input=says,
            capture_output=True,
            encoding="utf-8",
            timeout=30,
        )
        self.assertEqual(done.stderr, "")
        self.assertTrue(done.stdout.startswith(says), done.stdout)
        return done.returncode, done.stdout[len(says) :].splitlines()

    def test_what_works_is_left_as_it_is(self):
        self.assertEqual(self.run_it("todo bien, señor\n", 0), (0, []))

    def test_each_test_that_failed_is_told_with_its_reason(self):
        code, told = self.run_it(CARGO_TEST, 101)
        self.assertEqual(code, 101)
        self.assertEqual(
            told,
            [
                "::error title=mod%3A%3Afirst::thread 'mod::first' (77) panicked at tests/one.rs:7:5:%0A"
                "assertion `left == right` failed: 100%25, or%0A  left: 1%0A right: 2%0A"
                "note: run with `RUST_BACKTRACE=1` environment variable to display a backtrace",
                "::error title=second::no",
                "::error title=third::nor this",
            ],
        )

    def test_so_is_each_one_of_the_page(self):
        code, told = self.run_it(NODE_TEST, 1)
        self.assertEqual(code, 1)
        self.assertEqual(
            told,
            [
                "::error title=the first one%3A with%2C commas::duration_ms: 1635.4337%0A  error: |-%0A"
                "    Expected values to be strictly equal:%0A%0A    false !== true%0A%0A  stack: |-%0A"
                "    TestContext.<anonymous> (/tests/web_ui.test.cjs:1106:10)",
                "::error title=the second one::error: 'locator.click: Timeout 30000ms exceeded.'",
            ],
        )

    def test_a_program_that_did_not_get_to_the_end_is_told_too(self):
        ended = "process didn't exit successfully: `target/debug/deps/four-1a` (signal: 6, SIGABRT)"
        said = f"{CARGO_TEST}\nerror: test failed, to rerun pass `--test four`\n\nCaused by:\n  {ended}\n"
        _, told = self.run_it(said, 101)
        self.assertEqual(len(told), 4)
        how = ended.partition(": ")[2]
        self.assertEqual(told[3], f"::error title=It did not get to the end::{how}")

    def test_of_anything_else_the_last_lines(self):
        said = "".join(f"line {n}\n" for n in range(100))
        code, (told,) = self.run_it(said, 3)
        self.assertEqual(code, 3)
        self.assertIn("::line 60%0Aline 61%0A", told)
        self.assertTrue(told.endswith("%0Aline 99"), told)

    def test_what_does_not_fit_is_cut(self):
        failed = "".join(f"---- test_{n} stdout ----\n{'x' * 9000}é{n}\n" for n in range(30))
        _, told = self.run_it(f"failures:\n\n{failed}\nfailures:\n", 101)
        self.assertEqual(len(told), 10)
        self.assertTrue(told[8].startswith("::error title=test_8::xxx"), told[8][:40])
        self.assertTrue(told[8].endswith("xxé8"), told[8][-40:])
        self.assertLess(len(told[8]), 4100)
        others = "%0A".join(f"test_{n}" for n in range(9, 30))
        self.assertEqual(told[9], f"::error title=21 failures more::{others}")


if __name__ == "__main__":
    unittest.main()
