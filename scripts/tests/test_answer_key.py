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


def pe_with_pdata(code: dict[int, bytes], pdata: list[tuple[int, int, int]], unwind: dict[int, bytes]) -> bytes:
    """PE32+ with .text (raw bytes at given offsets), .rdata (unwind info) and .pdata,
    and the exception directory pointing at .pdata."""
    pe, opt_size, file_align = 0x40, 240, 0x200
    secs = [(b".text", TEXT_VA, 0x6000_0020), (b".rdata", 0x5000, 0x4000_0040), (b".pdata", 0x6000, 0x4000_0040)]
    out = bytearray(file_align * (1 + len(secs) * 8))
    out[0:2] = b"MZ"
    struct.pack_into("<I", out, 0x3C, pe)
    out[pe : pe + 4] = b"PE\0\0"
    struct.pack_into("<HH", out, pe + 4, 0x8664, len(secs))
    struct.pack_into("<H", out, pe + 20, opt_size)
    opt = pe + 24
    struct.pack_into("<H", out, opt, 0x20B)
    struct.pack_into("<I", out, opt + 108, 16)
    struct.pack_into("<II", out, opt + 112 + 3 * 8, 0x6000, len(pdata) * 12)
    raws = []
    for i, (name, va, chars) in enumerate(secs):
        base = opt + opt_size + i * 40
        raw = file_align * (1 + i * 8)
        raws.append(raw)
        out[base : base + 8] = name.ljust(8, b"\0")
        struct.pack_into("<IIII", out, base + 8, 0x1000, va, 0x1000, raw)
        struct.pack_into("<I", out, base + 36, chars)
    for off, b in code.items():
        out[raws[0] + off : raws[0] + off + len(b)] = b
    for off, b in unwind.items():
        out[raws[1] + off : raws[1] + off + len(b)] = b
    for i, entry in enumerate(pdata):
        struct.pack_into("<III", out, raws[2] + i * 12, *entry)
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

    def test_index_sorts_what_it_missed_by_kind(self):
        plain, chained = 0x5000, 0x5010
        unwind = {0x0: bytes([0x01, 0, 0, 0]), 0x10: bytes([0x01 | (0x4 << 3), 0, 0, 0])}
        pdata = [
            (TEXT_VA + 0x100, TEXT_VA + 0x140, plain),  # indexed, size 0x40
            (TEXT_VA + 0x200, TEXT_VA + 0x240, plain),  # primary we did not list
            (TEXT_VA + 0x300, TEXT_VA + 0x340, chained),  # cold chunk of another
            (TEXT_VA + 0x400, TEXT_VA + 0x480, plain),  # indexed, but our size is short
        ]
        code = {0x500: b"\xe9\x00\x00\x00\x00", 0x600: b"\x8b\xc1\xc3"}
        exe = self.dir / "pdata.exe"
        exe.write_bytes(pe_with_pdata(code, pdata, unwind))
        k = self.write("k.json", key([
            ("a", "0001:00000100"), ("b", "0001:00000110"), ("c", "0001:00000200"),
            ("d", "0001:00000300"), ("e", "0001:00000460"), ("f", "0001:00000500"),
            ("g", "0001:00000600")]))
        db = self.write("db.json", {"functions": [
            {"rva": TEXT_VA + 0x100, "size": 0x40},
            {"rva": TEXT_VA + 0x400, "size": 0x20}]})
        result = ak.index(k, exe, db)
        self.assertEqual(result["indexed"], 1)
        self.assertEqual(result["not_indexed_by_kind"], {
            "inside_indexed_function": 1,
            "inside_pdata_range": 1,
            "no_unwind_jump_thunk": 1,
            "no_unwind_other": 1,
            "pdata_chained_chunk": 1,
            "pdata_primary_start": 1,
        })
        self.assertEqual(sum(result["not_indexed_by_kind"].values()), result["not_indexed"])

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
