#!/usr/bin/env python3
"""Writes THIRD-PARTY-NOTICES.txt: the licences of the code that is inside the program.

    scripts/third_party_notices.py

Nearly all of them ask for their text to go with every copy, and a release is only binaries: the
program carries this file, and `netwatch licenses` shows it. The texts are the files that each crate
brings. It has to be written again when a dependency arrives, leaves or changes its licence:
tests/third_party_notices_test.py fails until then.
"""

import json
import re
import subprocess
import textwrap
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FILE = ROOT / "THIRD-PARTY-NOTICES.txt"

# What a release builds: each system has crates of its own
TARGETS = [
    "x86_64-unknown-linux-gnu",
    "aarch64-unknown-linux-gnu",
    "x86_64-pc-windows-msvc",
    "x86_64-apple-darwin",
    "aarch64-apple-darwin",
]

HEADER = """\
The licences of netwatch and of the code that it contains

netwatch is under MIT OR Apache-2.0, as you prefer. The program also contains the standard library of
Rust and these crates: each build has those of its system, and the list is that of all of them. After
it come the texts of their licences and their notices, under the names of those that bring each one.
That of the Apache License 2.0 is the first, and only once: it is for all that mention that licence.
"""

# Cargo does not mention it
RUST = ("Rust, standard library", "(MIT OR Apache-2.0) AND Unicode-3.0")

NAMES = re.compile(r"(un)?licen[sc]e|copying|copyright|notice|authors|third.?party", re.IGNORECASE)
# Of what a crate brings and the program does not have: a picture, and documentation
NOT_OF_THE_CODE = {"petgraph/assets/LICENSE.md", "security-framework/THIRD_PARTY"}

APACHE = "Apache-2.0"
APACHE_TERMS = re.compile(
    r"[ \t]*Apache License\s+Version 2\.0,? January 2004\b.*?END OF TERMS AND CONDITIONS", re.DOTALL
)
# The words that tell the text of each one of the others. A new licence needs its own here
TELLS = {
    "BSD-3-Clause": "may be used to endorse or promote products derived from this software",
    "ISC": "with or without fee is hereby granted provided that the above copyright notice",
    "MIT": "permission is hereby granted free of charge to any person obtaining a copy",
    "Unicode-3.0": "unicode license v3",
    "Zlib": "altered source versions must be plainly marked as such",
}


def cargo(command, target, *options):
    """What cargo says of the dependencies of all those systems."""
    targets = [f"--{target}={name}" for name in TARGETS]
    command = ["cargo", command, "--locked", *options, *targets]
    return subprocess.run(command, cwd=ROOT, check=True, stdout=subprocess.PIPE, encoding="utf-8").stdout


def crates():
    """Name, licence and folder of netwatch and of each crate that is built into it."""
    tree = cargo("tree", "target", "--edges=normal", "--prefix=none", "--format={p}")
    inside = set(re.findall(r"^(\S+) v(\S+)", tree, re.MULTILINE))
    known = json.loads(cargo("metadata", "filter-platform", "--format-version=1"))["packages"]
    return [
        (crate["name"], re.sub(r"\s*/\s*", " OR ", crate["license"] or "?"), Path(crate["manifest_path"]).parent)
        for crate in sorted(known, key=lambda crate: (crate["name"], crate["version"]))
        if (crate["name"], crate["version"]) in inside
    ]


def read(path):
    """What others wrote, without anything that a terminal could obey."""
    lines = path.read_text(encoding="utf-8-sig").splitlines()
    shown = ("".join(c if c.isprintable() or c == "\t" else " " for c in line).rstrip() for line in lines)
    return "\n".join(shown).strip("\n")


def words(text):
    """To compare texts: neither the lines, nor the punctuation, nor http or https matter."""
    return " ".join(re.findall(r"\w+", re.sub(r"https?://\S+", "", text.lower())))


def texts(name, folder):
    """What the files of a crate say, besides the terms of the Apache licence."""
    apache = read(ROOT / "LICENSE-APACHE")
    ours = APACHE_TERMS.search(apache)
    found = []
    for path in sorted(folder.glob("LICENSE-*") if folder == ROOT else folder.rglob("*")):
        inner = f"{name}/{path.relative_to(folder).as_posix()}"
        if not NAMES.match(path.name) or inner in NOT_OF_THE_CODE or path.suffix == ".rs" or not path.is_file():
            continue
        text = read(path)
        theirs = APACHE_TERMS.search(text)
        if theirs and words(theirs.group()) == words(ours.group()):
            before, after = text[: theirs.start()], text[theirs.end() :]
            # What follows only says how to use the licence, unless they wrote their copyright there
            if not words(before) and words(apache[ours.end() :]).startswith(words(after)):
                continue
            text = f"{before}[The terms of the Apache License 2.0, which are in the first text]{after}"
        found.append(text)
    return found


def fulfilled(licence, given):
    """Whether these texts are enough for a licence like `(MIT OR Apache-2.0) AND Unicode-3.0`."""
    return all(given & set(re.findall(r"[^\s()]+", part)) for part in licence.split(" AND "))


def document(found):
    """The file, for what `crates` says that there is."""
    listed, users = {}, {}
    for name, licence, folder in found:
        given = listed.setdefault((name, licence), {APACHE})
        for text in texts(name, folder):
            said = words(text)
            given.update(one for one, tell in TELLS.items() if tell in said)
            users.setdefault(said, (text, set()))[1].add(name)
    listed[RUST] = set().union(*listed.values())
    lacking = [f"{name}: {licence}" for (name, licence), given in listed.items() if not fulfilled(licence, given)]
    if lacking:
        raise SystemExit("\n  ".join(["No text of the licence of:", *lacking]))

    def order(name):
        return name != "netwatch", name != RUST[0], name.lower()

    width = max(len(name) for name, _ in listed) + 2
    parts = [HEADER, *(f"{name:<{width}}{licence}" for name, licence in sorted(listed, key=lambda one: order(one[0])))]
    blocks = [(sorted(names, key=order), text) for text, names in users.values()]
    blocks.sort(key=lambda block: (order(block[0][0]), block))
    line = "=" * 100
    for names, text in [(["Apache License 2.0"], read(ROOT / "LICENSE-APACHE")), *blocks]:
        parts += ["", line, textwrap.fill(", ".join(names), 100, break_on_hyphens=False), line, "", text]
    return "\n".join(parts) + "\n"


if __name__ == "__main__":
    written = document(crates()).encode()
    FILE.write_bytes(written)
    print(f"{FILE.name}: {len(written)} bytes")
