"""Tests for the library subtraction fixture's map reader and scorer (E12)."""

import importlib.util
import json
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPT = REPO_ROOT / "scripts" / "benchmark" / "library_fixture.py"
spec = importlib.util.spec_from_file_location("library_fixture", SCRIPT)
library_fixture = importlib.util.module_from_spec(spec)
spec.loader.exec_module(library_fixture)

# Hand-written in the layout MSVC's linker uses for /MAP.
MAP = """\
 game

 Preferred load address is 0000000140000000

  Address         Publics by Value              Rva+Base               Lib:Object

 0001:00000010       main                       0000000140001010 f   mod000.obj
 0001:00001000       deflate                    0000000140002000 f   deflate.obj
 0001:00002000       inflate                    0000000140003000 f i inflate.obj
 0002:00000000       z_errmsg                   0000000140005000     zutil.obj

 Static symbols

 0001:00001800       deflate_stored             0000000140002800 f   deflate.obj
"""


class LibraryFixtureTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        for d in ("game", "ref"):
            (self.root / "private" / d).mkdir(parents=True)
        (self.root / "private" / "game" / "game.map").write_text(MAP)
        (self.root / "private" / "ref" / "zlib_ref.map").write_text(MAP)
        (self.root / "private" / "ref" / "zlib_ref.exe").write_bytes(b"not a real exe")

    def tearDown(self):
        self.tmp.cleanup()

    def test_reads_only_library_functions(self):
        funcs = library_fixture.library_functions(MAP)
        self.assertEqual(funcs, {0x2000: {"deflate"}, 0x2800: {"deflate_stored"}, 0x3000: {"inflate"}})

    def test_names_file(self):
        doc = json.loads(library_fixture.names(self.root).read_text())
        self.assertEqual(doc["schema"], "sledgehammer.library-names/1")
        self.assertEqual(len(doc["build"]), 64)
        self.assertEqual([r["name"] for r in doc["functions"]], ["deflate", "deflate_stored", "inflate"])

    def test_score_counts_wrong_names(self):
        report = self.root / "r.json"
        report.write_text(json.dumps({
            "schema": "sledgehammer.library-match/1",
            "counts": {},
            "names": [
                {"game_rva": 0x2000, "name": "zlib::deflate"},
                {"game_rva": 0x1010, "name": "zlib::inflate"},
            ],
        }))
        s = library_fixture.score(self.root, report)
        self.assertEqual((s["right"], s["wrong"], s["game_zlib_functions"]), (1, 1, 3))
        self.assertEqual(library_fixture.main(["score", str(self.root), str(report)]), 1)


if __name__ == "__main__":
    unittest.main()
