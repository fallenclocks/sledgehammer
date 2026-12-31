"""Tests for scripts/check-docs.py. Run: python3 -m unittest discover -s scripts/tests"""

from __future__ import annotations

import importlib.util
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "check-docs.py"
spec = importlib.util.spec_from_file_location("check_docs", SCRIPT)
docs = importlib.util.module_from_spec(spec)
spec.loader.exec_module(docs)

SOURCE = '''const USAGE: &str = "\\
usage: sledgehammer-discover <command> [args]

A heading:
  look <folder> [--json]
        [--more]
                                        says something
  guide-stream <sha>                    for the recorder
  who-uses <exe>
";
'''


class Links(unittest.TestCase):
    def check(self, **pages: str) -> list[str]:
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            names = []
            for name, text in pages.items():
                (root / f"{name}.md").write_text(text, "utf-8")
                names.append(f"{name}.md")
            return docs.broken_links(root, names)

    def test_good_links_pass(self):
        two = "# Two\n\n## What `it` does, and why?\n\n## Again\n\n## Again\n"
        one = (
            "[a](two.md) [b](two.md#what-it-does-and-why) [c](two.md#again-1) [d](#one)\n"
            "[e](https://example.com/none.md) <img src=\"two.md\">\n\n# One\n"
        )
        self.assertEqual(self.check(one=one, two=two), [])

    def test_missing_file_and_heading_are_reported(self):
        problems = self.check(one="x\n[a](gone.md)\n[b](two.md#gone)\n[c]: gone.md\n", two="# Two\n")
        self.assertEqual([p.split(" ")[0] for p in problems], ["one.md:2:", "one.md:3:", "one.md:4:"])

    def test_code_is_not_a_link(self):
        self.assertEqual(self.check(one="`[a](gone.md)`\n```\n[b](gone.md)\n# No heading\n```\n"), [])
        self.assertEqual(len(self.check(one="```\n# Hidden\n```\n[a](#hidden)\n")), 1)

    def test_a_link_out_of_the_repository_is_reported(self):
        self.assertIn("leaves the repository", self.check(one="[a](../)\n")[0])


class Commands(unittest.TestCase):
    def test_commands_come_from_the_help_text(self):
        self.assertEqual(docs.listed_commands(SOURCE), ["guide-stream", "look", "who-uses"])

    def test_a_command_needs_a_guide(self):
        self.assertEqual(docs.missing_guides(SOURCE, "Take a look at who-uses-it."), ["look", "who-uses"])
        self.assertEqual(docs.missing_guides(SOURCE, "`look`, then\n$tool who-uses game.exe"), [])


if __name__ == "__main__":
    unittest.main()
