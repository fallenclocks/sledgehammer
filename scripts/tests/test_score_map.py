"""Tests for the map-file scorer of match-builds reports (N8 stage A)."""

import importlib.util
import json
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPT = REPO_ROOT / "scripts" / "benchmark" / "score_map.py"
spec = importlib.util.spec_from_file_location("score_map", SCRIPT)
score_map = importlib.util.module_from_spec(spec)
spec.loader.exec_module(score_map)

# Hand-written in the layout MSVC's linker uses for /MAP.
OLD_MAP = """\
 rtti_fixture

 Timestamp is 657a1234 (Thu Dec 14 10:00:00 2026)

 Preferred load address is 0000000140000000

 Start         Length     Name                   Class
 0001:00000000 00001000H .text$mn                CODE

  Address         Publics by Value              Rva+Base               Lib:Object

 0000:00000000       __guard_flags              0000000000000000     <absolute>
 0001:00000000       ?alpha@@YAHXZ              0000000140001000 f   fixture.obj
 0001:00000020       ?beta@@YAHXZ               0000000140001020 f   fixture.obj
 0001:00000020       ?beta_twin@@YAHXZ          0000000140001020 f   fixture.obj
 0001:00000040       ?gamma@@YAHXZ              0000000140001040 f i fixture.obj
 0001:00000060       ?gone@@YAHXZ               0000000140001060 f   fixture.obj
 0002:00000000       ??_7Entity@@6B@            0000000140002000     fixture.obj

 entry point at        0001:00000000

 Static symbols

 0001:00000080       helper                     0000000140001080 f   fixture.obj
"""

NEW_MAP = """\
 Preferred load address is 0000000140000000

  Address         Publics by Value              Rva+Base               Lib:Object

 0001:00000010       ?alpha@@YAHXZ              0000000140001010 f   fixture.obj
 0001:00000030       ?beta_twin@@YAHXZ          0000000140001030 f   fixture.obj
 0001:00000050       ?gamma@@YAHXZ              0000000140001050 f i fixture.obj

 Static symbols

 0001:00000090       helper                     0000000140001090 f   other.obj
 0001:000000a0       helper                     00000001400010a0 f   fixture.obj
"""


PDB_DUMP = """\
                       Public Symbols
  Records
       120 | S_PUB32 [size = 40] `??_7Entity@@6B@`
           flags = none, addr = 0002:0
       160 | S_PUB32 [size = 40] `?alpha@@YAHXZ`
           flags = function, addr = 0001:16
       200 | S_PUB32 [size = 40] `?hidden@?A0x1234abcd@@YAHXZ`
           flags = function, addr = 0001:48
  SECTION HEADER #1
     .text name
      1000 virtual size
      1000 virtual address
  SECTION HEADER #2
    .rdata name
      1000 virtual size
      2000 virtual address
"""


def report(*matches):
    return {"matches": [dict(m) for m in matches]}


class LoadMap(unittest.TestCase):
    def test_reads_functions_folds_and_statics(self):
        m = score_map.load_map(OLD_MAP)
        self.assertEqual(m[0x1000], {("?alpha@@YAHXZ", "")})
        # Folded by ICF: two names at one address.
        self.assertEqual(m[0x1020], {("?beta@@YAHXZ", ""), ("?beta_twin@@YAHXZ", "")})
        # Marked inline (f i) still counts.
        self.assertIn(0x1040, m)
        # A static is told apart by its object file.
        self.assertEqual(m[0x1080], {("helper", "fixture.obj")})
        # Data symbols (no 'f') and absolute symbols are not functions.
        self.assertNotIn(0x2000, m)
        self.assertNotIn(0, m)

    def test_refuses_text_that_is_not_a_map(self):
        with self.assertRaises(ValueError):
            score_map.load_map("hello\n")


class Score(unittest.TestCase):
    def setUp(self):
        self.old = score_map.load_map(OLD_MAP)
        self.new = score_map.load_map(NEW_MAP)

    def test_every_outcome(self):
        r = report(
            {"old_rva": 0x1000, "new_rva": 0x1010, "reason": "exact_fingerprint"},
            # beta was folded with beta_twin; the new build keeps beta_twin: correct.
            {"old_rva": 0x1020, "new_rva": 0x1030, "reason": "exact_rtti_slot"},
            # gamma placed on alpha: wrong.
            {"old_rva": 0x1040, "new_rva": 0x1010, "reason": "call_graph_wave"},
            {"old_rva": 0x1060, "reason": "unmatched"},
            {"old_rva": 0x1000, "reason": "ambiguous"},
            # Not a function start in the old map.
            {"old_rva": 0x1004, "new_rva": 0x1010, "reason": "exact_fingerprint"},
            # The static helper from fixture.obj went to other.obj's helper: wrong.
            {"old_rva": 0x1080, "new_rva": 0x1090, "reason": "exact_unique_strings"},
        )
        rows = score_map.score(r, self.old, self.new)
        self.assertEqual(rows["exact_fingerprint"]["correct"], 1)
        self.assertEqual(rows["exact_fingerprint"]["unscored"], 1)
        self.assertEqual(rows["exact_rtti_slot"]["correct"], 1)
        self.assertEqual(rows["call_graph_wave"]["wrong"], 1)
        self.assertEqual(rows["unmatched"]["rightly_unmatched"], 1)
        self.assertEqual(rows["ambiguous"]["missed"], 1)
        self.assertEqual(rows["exact_unique_strings"]["wrong"], 1)
        # Only the exact_* wrong match fails by default.
        self.assertEqual(score_map.failing(rows, None), 1)
        self.assertEqual(score_map.failing(rows, ["call_graph_wave"]), 1)
        self.assertEqual(score_map.failing(rows, ["exact_rtti_slot"]), 0)
        # Since string-only pairs left the exact grades, the same wrong pair under its
        # current name does not fail the run by default.
        r = report({"old_rva": 0x1080, "new_rva": 0x1090, "reason": "unique_strings"})
        rows = score_map.score(r, self.old, self.new)
        self.assertEqual(rows["unique_strings"]["wrong"], 1)
        self.assertEqual(score_map.failing(rows, None), 0)

    def test_an_allowance_passes_a_known_limit_and_fails_above_it(self):
        import collections

        rows = {
            "exact_fingerprint": collections.Counter(correct=7809, wrong=4),
            "exact_rtti_slot": collections.Counter(correct=10, wrong=1),
        }
        # 4 of 7,813 is 512 per million: inside 1,000, outside 500.
        self.assertEqual(score_map.failing(rows, None, {"exact_fingerprint": 1000}), 1)
        self.assertEqual(score_map.failing(rows, None, {"exact_fingerprint": 500}), 5)
        # An allowance never covers another reason.
        self.assertEqual(score_map.failing(rows, ["exact_fingerprint"], {"exact_fingerprint": 1000}), 0)
        self.assertEqual(score_map.parse_allowances(["exact_fingerprint=1000"]), {"exact_fingerprint": 1000.0})
        with self.assertRaises(ValueError):
            score_map.parse_allowances(["exact_fingerprint"])

    def test_a_grade_field_wins_over_the_reason(self):
        r = report({"old_rva": 0x1000, "new_rva": 0x1010, "reason": "x", "grade": "anchor"})
        self.assertEqual(score_map.score(r, self.old, self.new)["anchor"]["correct"], 1)

    def test_render_states_the_bound_with_the_count(self):
        r = report({"old_rva": 0x1000, "new_rva": 0x1010, "reason": "exact_fingerprint"})
        text = score_map.render(score_map.score(r, self.old, self.new))
        self.assertIn("0 wrong of 1 scored matches", text)
        self.assertIn("300.00%", text)


class Cli(unittest.TestCase):
    def test_exit_code_and_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            (d / "old.map").write_text(OLD_MAP, encoding="utf-8")
            (d / "new.map").write_text(NEW_MAP, encoding="utf-8")
            good = report({"old_rva": 0x1000, "new_rva": 0x1010, "reason": "exact_fingerprint"})
            bad = report({"old_rva": 0x1040, "new_rva": 0x1010, "reason": "exact_fingerprint"})
            (d / "good.json").write_text(json.dumps(good), encoding="utf-8")
            (d / "bad.json").write_text(json.dumps(bad), encoding="utf-8")
            args = [str(d / "old.map"), str(d / "new.map")]
            self.assertEqual(score_map.main([str(d / "good.json"), *args, "--json"]), 0)
            self.assertEqual(score_map.main([str(d / "bad.json"), *args]), 1)


class PdbDump(unittest.TestCase):
    def test_public_functions_at_their_rva(self):
        self.assertEqual(
            score_map.load_pdb_dump(PDB_DUMP),
            {0x1010: {("?alpha@@YAHXZ", "")}, 0x1030: {("?hidden@?A0x@@YAHXZ", "")}},
        )

    def test_a_dump_without_section_headers_is_refused(self):
        with self.assertRaisesRegex(ValueError, "section-headers"):
            score_map.load_pdb_dump(PDB_DUMP[: PDB_DUMP.index("  SECTION HEADER")])


class DescribeTests(unittest.TestCase):
    def test_counts_flagged_and_unflagged_publics_per_section(self):
        d = score_map.describe(OLD_MAP)
        self.assertEqual(d["by_section"]["0001"], {"function_flag": 6})  # five publics and one static
        self.assertEqual(d["by_section"]["0002"], {"no_flag": 1})
        self.assertIn("??_7Entity@@6B@", d["unflagged_samples"]["0002"][0])


if __name__ == "__main__":
    unittest.main()
