#!/usr/bin/env python3
"""Runs a command of the CI and, if it fails, says why in the page of the run.

The log of a run has thousands of lines, and only who signs in can read it. This writes an annotation
of GitHub Actions for each test of `cargo test` or of `node --test` that failed, with what it said; of any
other command, its last lines. The output and the exit code are those of the command.

    scripts/ci_run.py cargo test --locked --no-fail-fast
"""

import re
import subprocess
import sys

# What GitHub keeps: annotations of a step, and characters of each one
MOST = 10
LONGEST = 4000
LAST_LINES = 40

COLOURS = re.compile(r"\x1b\[[0-9;]*m")
# `cargo test` repeats at the end of each program what its failed tests wrote
FAILED_TEST = re.compile(
    r"^---- (\S.*?) stdout ----\n(.*?)(?=^---- \S.*? stdout ----\n|^failures:\n|\Z)", re.MULTILINE | re.DOTALL
)
# `node --test` tells it only where each one failed. This is how it writes when nobody is looking: TAP
FAILED_NODE_TEST = re.compile(r"^not ok \d+ - ([^\n]*)\n  ---\n(.*?)^  \.\.\.$", re.MULTILINE | re.DOTALL)
# Of one that ends before that, `cargo` says how: a signal, for example
ENDED = re.compile(r"^ *process didn't exit successfully: (.*)$", re.MULTILINE)


def shortened(text):
    """The beginning says which assertion it was, and the end what was seen."""
    text = text.strip()
    if len(text) <= LONGEST:
        return text
    beginning = LONGEST // 4
    return f"{text[:beginning]}\n[…]\n{text[beginning + 5 - LONGEST:]}"


def failures(command, log):
    """A title and a message for each thing to tell of a command that failed."""
    log = COLOURS.sub("", log)
    found = [*FAILED_TEST.findall(log), *FAILED_NODE_TEST.findall(log)]
    found += (("It did not get to the end", how) for how in ENDED.findall(log))
    if not found:
        return [(command, "\n".join(log.splitlines()[-LAST_LINES:]))]
    if len(found) > MOST:
        others = [name for name, _ in found[MOST - 1 :]]
        found[MOST - 1 :] = [(f"{len(others)} failures more", "\n".join(others))]
    return found


def annotation(title, message):
    """https://docs.github.com/actions/reference/workflows-and-actions/workflow-commands"""

    def escaped(text, characters):
        for character in characters:
            text = text.replace(character, f"%{ord(character):02X}")
        return text

    title = escaped(" ".join(title.split())[:200], "%:,")
    return f"::error title={title}::{escaped(shortened(message), '%' + chr(13) + chr(10))}"


def main(command):
    # On Windows, the output would be written with the characters of its language
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    lines = []
    with subprocess.Popen(
        command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, encoding="utf-8", errors="replace"
    ) as process:
        for line in process.stdout:
            print(line, end="", flush=True)
            lines.append(line)
    if process.returncode:
        for title, message in failures(" ".join(command), "".join(lines)):
            print(annotation(title, message), flush=True)
    # A negative one is the signal that ended it
    return process.returncode if process.returncode >= 0 else 1


if __name__ == "__main__":
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    sys.exit(main(sys.argv[1:]))
