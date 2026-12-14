"""Tests for the answer-key scorer (E7). Synthetic keys only; no game file is used."""

import contextlib
import io
import json
import struct
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "scripts" / "benchmark"))

import answer_key as ak  # noqa: E402

TEXT_VA, DATA_VA = 0x1000, 0x8000


def tiny_pe() -> bytes:
    """MZ + PE headers with a code section and a data section, nothing else."""
    pe = 0x40
    out = bytearray(0x200)
    out[0:2] = b"MZ"
    struct.pack_into("<I", out, 0x3C, pe)
    out[pe : pe + 4] = b"PE\0\0"
    struct.pack_into("<HH", out, pe + 4, 0x8664, 2)  # machine, sections
    struct.pack_into("<H", out, pe + 20, 0)  # no optional header in this stub
    table = pe + 24
    for i, (name, va, chars) in enumerate(((b".text", TEXT_VA, 0x6000_0020), (b".data", DATA_VA, 0xC000_0040))):
        base = table + i * 40
        out[base : base + 8] = name.ljust(8, b"\0")
        struct.pack_into("<II", out, base + 8, 0x4000, va)
        struct.pack_into("<I", out, base + 36, chars)
    return bytes(out)


def key(entries) -> dict:
    return {"Addresses": [{"hash": h, "offset": o, "secondary hash": "x", "symbol": "SecretName"} for h, o in entries]}


class AnswerKeyTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.exe = self.dir / "game.exe"
        self.exe.write_bytes(tiny_pe())

    def tearDown(self):
        self.tmp.cleanup()

    def write(self, name, doc) -> Path:
        p = self.dir / name
        p.write_text(json.dumps(doc), encoding="utf-8")
        return p

    def run_main(self, *argv) -> tuple[int, str]:
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            code = ak.main([str(a) for a in argv])
        return code, buf.getvalue()

    def test_inspect_reports_shape_without_values(self):
        k = self.write("k.json", key([("111", "0001:00000010"), ("222", "0001:00000020"),
                                      ("222", "0002:00000004"), ("333", "0002:00000008"),
                                      ("444", "nonsense")]))
        result = ak.inspect(k, self.exe)
        self.assertEqual(result["layout"], "object with one list field 'Addresses'")
        self.assertEqual(result["entries"], 5)
        self.assertEqual(result["fields"]["symbol"], 5)
        self.assertEqual(result["offsets_section_colon_offset"], 4)
        self.assertEqual(result["unique_hashes"], 3)
        self.assertEqual(result["repeated_hashes"], 1)
        self.assertEqual(result["by_section_kind"], {"code": 2, "data": 2, "unmapped": 1})
        code, text = self.run_main("inspect", k, "--exe", self.exe, "--json")
        self.assertEqual(code, 0)
        for secret in ("SecretName", "111", "222", "0001:"):
            self.assertNotIn(secret, text)

    def test_match_scores_each_pass_against_the_joined_keys(self):
        old = self.write("old.json", key([("a1", "0001:00000100"), ("b2", "0001:00000200"),
                                          ("c3", "0001:00000300"), ("d4", "0001:00000400")]))
        new = self.write("new.json", key([("a1", "0001:00000110"), ("b2", "0001:00000210"),
                                          ("c3", "0001:00000310")]))
        T = TEXT_VA
        report = self.write("report.json", {"matches": [
            {"old_rva": T + 0x100, "new_rva": T + 0x110, "reason": "exact_fingerprint"},
            {"old_rva": T + 0x200, "new_rva": T + 0x210, "reason": "call_graph_wave"},
            {"old_rva": T + 0x300, "new_rva": T + 0x210, "reason": "call_graph_wave"},
            {"old_rva": T + 0x400, "reason": "unmatched"},
            {"old_rva": T + 0x500, "new_rva": T + 0x510, "reason": "exact_fingerprint"},
        ]})
        cal = self.write("cal.json", {"roads": [
            {"road": "call_graph_wave", "wrong_ppm_upper": 55723.0, "clears_gate": False}]})
        result = ak.match(old, self.exe, new, self.exe, report, cal, 100.0)
        self.assertEqual(result["joined_pairs"], 3)
        fp, wave = result["roads"]["exact_fingerprint"], result["roads"]["call_graph_wave"]
        self.assertEqual((fp["correct"], fp["wrong"], fp["unscored"]), (1, 0, 1))
        self.assertEqual((wave["correct"], wave["wrong"]), (1, 1))
        self.assertFalse(wave["clears_gate"])
        self.assertEqual(wave["holdout_wrong_ppm_upper"], 55723.0)
        self.assertEqual(result["roads"]["unmatched"]["rightly_unmatched"], 1)
        self.assertEqual(result["failing_wrong"], 0)
        code, text = self.run_main("match", old, self.exe, new, self.exe, report, "--json")
        self.assertEqual(code, 0)
        for secret in ("a1", "b2", "SecretName", "0x"):
            self.assertNotIn(secret, text)

    def test_a_wrong_exact_match_fails_the_run(self):
        old = self.write("old.json", key([("a1", "0001:00000100"), ("b2", "0001:00000200")]))
        new = self.write("new.json", key([("a1", "0001:00000100"), ("b2", "0001:00000200")]))
        report = self.write("report.json", {"matches": [
            {"old_rva": TEXT_VA + 0x100, "new_rva": TEXT_VA + 0x200, "reason": "exact_unique_strings"}]})
        code, _ = self.run_main("match", old, self.exe, new, self.exe, report)
        self.assertEqual(code, 1)

    def test_index_counts_coverage_and_leaves(self):
        k = self.write("k.json", key([("a", "0001:00000100"), ("b", "0001:00000200"), ("c", "0002:00000010")]))
        db = self.write("db.json", {"functions": [
            {"rva": TEXT_VA + 0x100, "quarantined": False},
            {"rva": TEXT_VA + 0x200, "quarantined": False, "leaf": True},
            {"rva": TEXT_VA + 0x300, "quarantined": False}]})
        result = ak.index(k, self.exe, db)
        self.assertEqual(result["key_code_entries"], 2)
        self.assertEqual(result["indexed"], 2)
        self.assertEqual(result["indexed_as_leaf"], 1)
        self.assertEqual(result["indexed_not_in_key"], 1)

    def test_the_bound_matches_the_rust_calibration(self):
        self.assertAlmostEqual(ak.upper_bound_95(0, 304) * 1e6, 9806.0, delta=1.0)
        self.assertAlmostEqual(ak.upper_bound_95(1, 100), 0.04656, delta=1e-5)
        self.assertEqual(ak.upper_bound_95(0, 0), 1.0)

    def test_a_key_inside_the_repository_is_refused(self):
        inside = REPO_ROOT / "scripts" / "tests" / "never_a_key.json"
        with self.assertRaises(SystemExit):
            ak.load_key(inside)


if __name__ == "__main__":
    unittest.main()
