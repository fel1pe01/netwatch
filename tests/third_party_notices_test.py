"""`scripts/third_party_notices.py`: the program carries the licences of what it contains."""

import difflib
import importlib.util
import re
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "third_party_notices.py"

spec = importlib.util.spec_from_file_location("third_party_notices", SCRIPT)
notices = importlib.util.module_from_spec(spec)
spec.loader.exec_module(notices)

MIT = "Copyright (c) {}\n\nPermission is hereby granted, free of charge, to any person obtaining a copy\nof it."
APACHE = (ROOT / "LICENSE-APACHE").read_text(encoding="utf-8")


class TheFile(unittest.TestCase):
    def test_it_has_what_the_program_contains_now(self):
        written = notices.FILE.read_text(encoding="utf-8").splitlines()
        now = notices.document(notices.crates()).splitlines()
        changes = list(difflib.unified_diff(written, now, "written", "now", lineterm="", n=0))
        if changes:
            advice = f"The dependencies have changed: run scripts/{SCRIPT.name} and commit {notices.FILE.name}"
            self.fail("\n".join([advice, *changes[:40]]))

    def test_it_is_about_every_program_of_a_release(self):
        workflow = (ROOT / ".github/workflows/release.yml").read_text(encoding="utf-8")
        dockerfile = (ROOT / "Dockerfile").read_text(encoding="utf-8")
        built = re.findall(r"^ +target: (\w+-\S+)$", workflow, re.M) + re.findall(r"; target=(\S+) ;;", dockerfile)
        self.assertEqual(sorted(built), sorted(notices.TARGETS))


class WhatItWrites(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.folder = Path(temporary.name)

    def crate(self, name, licence, files):
        for path, text in files.items():
            (self.folder / name / path).parent.mkdir(parents=True, exist_ok=True)
            (self.folder / name / path).write_bytes(text.encode())
        return name, licence, self.folder / name

    def document(self, *crates):
        # That of the tables of the standard library
        characters = self.crate("characters", "Unicode-3.0", {"LICENSE": "UNICODE LICENSE V3"})
        return notices.document([*crates, characters])

    def test_a_text_that_several_bring_is_there_once(self):
        text = self.document(
            self.crate("one", "MIT", {"LICENSE": MIT.format("Ana"), "src/copied/LICENSE": MIT.format("Eva")}),
            self.crate("two", "MIT", {"license.md": MIT.format("Ana").replace("\n", "\r\n    "), "src/notices.rs": MIT.format("No")}),
        )
        self.assertRegex(text, r"\none +MIT\ntwo +MIT\n")
        self.assertIn(f"\none, two\n{'=' * 100}\n\n{MIT.format('Ana')}\n", text)
        self.assertIn(f"\none\n{'=' * 100}\n\n{MIT.format('Eva')}\n", text)
        self.assertEqual(text.count("Permission is hereby granted"), 2)

    def test_the_terms_of_apache_are_there_once_and_each_copyright_stays(self):
        theirs = APACHE.replace("[yyyy] [name of copyright owner]", "2020 Ana").replace("http://", "https://")
        self.assertNotEqual(theirs, APACHE)
        text = self.document(
            self.crate("same", "Apache-2.0", {"LICENSE": APACHE.replace("\n", "\r\n")}),
            self.crate("theirs", "Apache-2.0", {"LICENSE": theirs + "\nWith an exception"}),
            self.crate("without", "MIT OR Apache-2.0", {"src/lib.rs": ""}),
        )
        self.assertEqual(text.count("END OF TERMS AND CONDITIONS"), 1)
        self.assertNotIn("\nsame\n", text)
        end = text.split(f"\ntheirs\n{'=' * 100}\n", 1)[1]
        self.assertRegex(end, r"(?s)^\n\[The terms of the Apache License 2\.0.*Copyright 2020 Ana\n.*\nWith an exception\n")

    def test_other_terms_are_not_taken_for_those_of_apache(self):
        text = self.document(
            self.crate("other", "Apache-2.0", {"LICENSE": APACHE.replace("royalty-free", "not royalty-free")})
        )
        self.assertEqual(text.count("END OF TERMS AND CONDITIONS"), 2)

    def test_it_says_which_crates_do_not_bring_their_licence(self):
        with self.assertRaises(SystemExit) as lacking:
            self.document(
                self.crate("fine", "(Apache-2.0 OR MIT) AND MIT", {"COPYING": MIT.format("Ana")}),
                self.crate("half", "MIT AND BSD-3-Clause", {"LICENSE": MIT.format("Ana")}),
                self.crate("none", "MIT", {"src/lib.rs": ""}),
                self.crate("unknown", "New-1.0", {"LICENSE": "New licence"}),
            )
        self.assertEqual(
            str(lacking.exception),
            "No text of the licence of:\n  half: MIT AND BSD-3-Clause\n  none: MIT\n  unknown: New-1.0",
        )

    def test_a_terminal_only_shows_it(self):
        text = self.document(self.crate("odd", "MIT", {"LICENSE": MIT.format("\x1b]0;title\x07 A\u202ena\x0c é")}))
        self.assertIn("Copyright (c)  ]0;title  A na\n é\n", text)
        self.assertTrue(all(character.isprintable() or character in "\n\t" for character in text))


if __name__ == "__main__":
    unittest.main()
