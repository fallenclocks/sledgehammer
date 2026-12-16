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

    def _write_bundle(self, name: str, exe_bytes: bytes, entries: list[tuple[int, str, str, int]]) -> Path:
        """Writes a minimal valid dist/package/{manifest.json,table.shrt} for testing."""
        import hashlib

        build_bytes = hashlib.sha256(exe_bytes).digest()
        build_hex = build_bytes.hex()
        id_base = 1
        id_count = len(entries)
        kind_bits = {"function": 0, "data": 1, "vtable": 2, "field_offset": 3}

        rva_sec = bytearray()
        meta_sec = bytearray()
        symbols = []
        for idx, (sym_id, sym_key, kind, val_or_held) in enumerate(entries):
            is_held = val_or_held < 0
            rva_val = 0 if is_held else val_or_held
            meta = (kind_bits[kind] & 0b11) | (1 << 7) | ((1 << 2) if is_held else 0)
            rva_sec += struct.pack("<I", rva_val)
            meta_sec += struct.pack("<I", meta)
            symbols.append({
                "key": sym_key,
                "id": sym_id,
                "kind": kind,
                "domain": "cap.core",
                "contract_revision": 1,
                "status": "held" if is_held else "available",
            })

        def pad8(buf: bytearray) -> bytes:
            rem = len(buf) & 7
            return bytes(buf) + (b"\0" * (8 - rem) if rem else b"")

        rva_raw = pad8(rva_sec)
        meta_raw = pad8(meta_sec)
        header_len = 88
        dir_len = 2 * 24
        rva_off = header_len + dir_len
        meta_off = rva_off + len(rva_raw)
        total_len = meta_off + len(meta_raw)

        buf = bytearray(total_len)
        buf[0:8] = ak.SHRT_MAGIC
        struct.pack_into("<HHIQQII", buf, 8, 1, 0, header_len, total_len, 0, 1, 2)
        buf[40:72] = build_bytes
        struct.pack_into("<QI", buf, 72, id_base, id_count)
        struct.pack_into("<4sIQQ", buf, header_len, b"RVA ", 1, rva_off, len(rva_sec))
        struct.pack_into("<4sIQQ", buf, header_len + 24, b"META", 1, meta_off, len(meta_sec))
        buf[rva_off : rva_off + len(rva_raw)] = rva_raw
        buf[meta_off : meta_off + len(meta_raw)] = meta_raw
        checksum = ak._fnv64_skip(bytes(buf), 24, 32)
        struct.pack_into("<Q", buf, 24, checksum)

        shrt_bytes = bytes(buf)
        manifest = {
            "schema": "sledgehammer.address-package/1",
            "library": "test.game",
            "release": 1,
            "build": build_hex,
            "target": "x86_64-pc-windows-msvc",
            "database_sha256": "0" * 64,
            "payload_sha256": hashlib.sha256(shrt_bytes).hexdigest(),
            "symbols": symbols,
        }
        out = self.dir / name
        pkg = out / "dist" / "package"
        pkg.mkdir(parents=True, exist_ok=True)
        (pkg / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
        (pkg / "table.shrt").write_bytes(shrt_bytes)
        return out

    def test_bundle_scores_zero_wrong_gate_goals_and_never_leaks_symbols(self):
        exe_bytes = self.exe.read_bytes()
        k = self.write("k.json", key([("a1", "0001:00000100"), ("b2", "0002:00000040")]))
        good = self._write_bundle("good-bundle", exe_bytes, [
            (1, "core.asset_loader", "function", TEXT_VA + 0x100),
            (2, "jackpot.reflection_table", "data", DATA_VA + 0x40),
            (3, "rpg.quest_state", "function", -1),  # Held tombstone
        ])
        goals = self.write("goals.json", {
            "goals": [
                {"id": "core.asset_loader", "status": "approved", "evidence": []},
                {"id": "jackpot.reflection_table", "status": "approved", "evidence": []},
                {"id": "rpg.quest_state", "status": "held", "evidence": [{"stance": "contradictory"}]},
                {"id": "core.frame_tick", "status": "pending", "evidence": []},
            ]
        })
        code, text = self.run_main(
            "bundle", k, self.exe, good, "--goals", goals, "--review-seconds", "180", "--json"
        )
        self.assertEqual(code, 0)
        doc = json.loads(text)
        self.assertEqual(doc["schema"], "sledgehammer.answer-key-bundle/1")
        self.assertEqual(doc["approved_total"], 2)
        self.assertEqual(doc["held_total"], 1)
        self.assertEqual(doc["in_answer_key"], 2)
        self.assertEqual(doc["wrong_public_bindings"], 0)
        self.assertTrue(doc["clears_zero_wrong_gate"])
        self.assertEqual(doc["active_review_seconds"], 180)
        self.assertEqual(doc["goals"]["total"], 4)
        self.assertEqual(doc["goals"]["approved"], 2)
        self.assertEqual(doc["goals"]["conflicts"], 1)
        self.assertEqual(doc["goals"]["approval_coverage_bps"], 5000)
        for secret in ("SecretName", "core.asset_loader", "a1", "b2", "0x"):
            self.assertNotIn(secret, text)

        # Wrong public binding (function pointing into .data) must fail the gate with exit 1.
        bad = self._write_bundle("bad-bundle", exe_bytes, [
            (1, "core.wrong_fn", "function", DATA_VA + 0x40),
        ])
        bad_code, bad_text = self.run_main("bundle", k, self.exe, bad, "--json")
        self.assertEqual(bad_code, 1)
        bad_doc = json.loads(bad_text)
        self.assertEqual(bad_doc["wrong_public_bindings"], 1)
        self.assertFalse(bad_doc["clears_zero_wrong_gate"])

        # Tampered SHRT checksum is rejected.
        shrt_path = good / "dist" / "package" / "table.shrt"
        tampered = bytearray(shrt_path.read_bytes())
        tampered[-1] ^= 0xFF
        shrt_path.write_bytes(bytes(tampered))
        with self.assertRaises(ak.KeyShapeError):
            ak.bundle(k, self.exe, good)


if __name__ == "__main__":
    unittest.main()
