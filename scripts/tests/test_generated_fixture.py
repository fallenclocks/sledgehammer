"""Tests for the generated two-build fixture and its scorer (N8 stage B)."""

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
BENCH = REPO_ROOT / "scripts" / "benchmark"
sys.path.insert(0, str(BENCH))


import generated_fixture as gen  # noqa: E402
import score_fixture as score  # noqa: E402


def generate(root, modules=4, seed=7):
    return gen.generate(Path(root), modules=modules, seed=seed)


def sources(root, build):
    src = Path(root) / "private" / "src" / build
    return {p.name: p.read_text(encoding="utf-8") for p in sorted(src.glob("*.cpp"))}


class GeneratorTests(unittest.TestCase):
    def test_same_seed_gives_the_same_fixture(self):
        with tempfile.TemporaryDirectory() as a, tempfile.TemporaryDirectory() as b:
            self.assertEqual(generate(a), generate(b))
            for build in gen.BUILDS:
                self.assertEqual(sources(a, build), sources(b, build))

    def test_layout_is_natural_alignment(self):
        fields = [gen.Field("a", "unsigned char", 1, 1), gen.Field("b", "long long", 8, 8), gen.Field("c", "short", 2, 2)]
        lay, size = gen.layout(fields)
        self.assertEqual([e["offset"] for e in lay], [0, 8, 16])
        self.assertEqual(size, 24)

    def test_edits_match_the_sources(self):
        with tempfile.TemporaryDirectory() as root:
            oracle = generate(root, modules=6)
            v1 = "".join(sources(root, "v1").values())
            v2 = "".join(sources(root, "v2").values())
            defined = lambda text, tok: re.search(rf"int {tok}\(", text) is not None  # noqa: E731
            edits = {f["edit"] for f in oracle["functions"]}
            self.assertTrue({"unchanged", "changed", "shifted", "removed", "added"} <= edits)
            for f in oracle["functions"]:
                if f["kind"] not in ("accessor", "constant", "command"):
                    continue
                self.assertEqual(defined(v1, f["token"]), f["edit"] != "added", f)
                self.assertEqual(defined(v2, f["token"]), f["edit"] != "removed", f)

    def test_shifted_accessors_read_fields_that_moved(self):
        with tempfile.TemporaryDirectory() as root:
            oracle = generate(root, modules=6)
            layouts = oracle["layouts"]
            shifted = [f for f in oracle["functions"] if f["edit"] == "shifted"]
            self.assertTrue(shifted)
            for f in shifted:
                # Only a struct that gained a field in v2 can shift an offset.
                self.assertGreater(len(layouts["v2"][f["owner"]]["fields"]), len(layouts["v1"][f["owner"]]["fields"]))

    def test_tokens_never_appear_inside_string_literals(self):
        # Tokens are names the binary never carries; the leak check after each build
        # relies on this.
        with tempfile.TemporaryDirectory() as root:
            generate(root)
            for build in gen.BUILDS:
                for name, text in sources(root, build).items():
                    for literal in re.findall(r'"([^"]*)"', text):
                        self.assertIsNone(gen.TOKEN.search(literal.encode()), (name, literal))

    def test_tables_real_and_decoy(self):
        with tempfile.TemporaryDirectory() as root:
            oracle = generate(root, modules=5)
            real = [t for t in oracle["tables"] if t["real"]]
            decoy = [t for t in oracle["tables"] if not t["real"]]
            self.assertEqual(len(real), 15)
            self.assertEqual(len(decoy), 10)
            for t in real:
                for b in gen.BUILDS:
                    self.assertEqual(t["entries"][b], len(oracle["layouts"][b][t["struct"]]["fields"]))

    def test_both_kinds_of_function_are_generated(self):
        with tempfile.TemporaryDirectory() as root:
            oracle = generate(root, modules=6)
            for kind in ("accessor", "constant", "method", "command"):
                leaf = {f["leaf"] for f in oracle["functions"] if f["kind"] == kind}
                self.assertEqual(leaf, {True, False}, kind)

    def test_hardening_variants_generate_expected_shapes(self):
        for variant in ("scrambled-rtti", "no-rtti", "thunked", "aggressive-icf"):
            with tempfile.TemporaryDirectory() as root:
                oracle = gen.generate(Path(root), modules=3, seed=7, variant=variant)
                self.assertEqual(oracle["variant"], variant)
                v1 = "".join(sources(root, "v1").values())
                if variant == "thunked":
                    self.assertIn("sh_thunk_", v1)
                    self.assertIn("sh_computed_jmp_0", v1)
                    self.assertIn("sh_computed_call_0", v1)
                    self.assertEqual(len(oracle["computed_dispatchers"]), 6)
                elif variant == "aggressive-icf":
                    self.assertIn("0x1337", v1)
                for build in gen.BUILDS:
                    for name, text in sources(root, build).items():
                        for literal in re.findall(r'"([^"]*)"', text):
                            self.assertIsNone(gen.TOKEN.search(literal.encode()), (variant, name, literal))

    def test_scramble_rtti_bytes_is_deterministic_length_preserving_and_per_build(self):
        sample = b"\x00\x00.?AVNode0@@\x00padding.?AUMixin0@@\x00tail"
        out_v1, count1 = gen.scramble_rtti_bytes(sample, seed=1, build="v1")
        out_v1_again, _ = gen.scramble_rtti_bytes(sample, seed=1, build="v1")
        out_v2, count2 = gen.scramble_rtti_bytes(sample, seed=1, build="v2")
        self.assertEqual(count1, 2)
        self.assertEqual(count2, 2)
        self.assertEqual(len(out_v1), len(sample))
        self.assertEqual(out_v1, out_v1_again)
        self.assertNotEqual(out_v1, out_v2)
        self.assertIsNone(gen.RTTI_NAME.search(out_v1))
        self.assertIsNone(gen.RTTI_NAME.search(out_v2))
        self.assertIsNone(gen.TOKEN.search(out_v1))
        self.assertIsNone(gen.TOKEN.search(out_v2))
        self.assertTrue(out_v1.endswith(b"\x00tail"))

    @unittest.skipUnless(shutil.which("clang++"), "clang++ not installed")
    def test_sources_compile_for_an_msvc_target(self):
        for variant in ("plain", "thunked", "aggressive-icf"):
            with tempfile.TemporaryDirectory() as root:
                gen.generate(Path(root), modules=2, seed=7, variant=variant)
                for build in gen.BUILDS:
                    for p in sorted((Path(root) / "private" / "src" / build).glob("*.cpp")):
                        proc = subprocess.run(
                            ["clang++", "--target=x86_64-pc-windows-msvc", "-std=c++17", "-fsyntax-only", str(p)],
                            capture_output=True, text=True, check=False,
                        )
                        self.assertEqual(proc.returncode, 0, (variant, proc.stderr))


MAP_HEAD = """\
 fixture

 Preferred load address is 0000000140000000

  Address         Publics by Value              Rva+Base               Lib:Object

"""


def map_text(rows):
    return MAP_HEAD + "\n".join(
        f" 0001:00000000       {name:26} {0x140000000 + rva:016x} {'f ' if flag else '  '}  mod000.obj"
        for name, rva, flag in rows
    ) + "\n"


ORACLE = {
    "functions": [
        {"token": "fx00001", "kind": "constant", "edit": "unchanged", "leaf": False},
        {"token": "fx00002", "kind": "constant", "edit": "changed", "leaf": False},
        {"token": "fx00003", "kind": "constant", "edit": "removed", "leaf": False},
        {"token": "fx00004", "kind": "method", "edit": "unchanged", "leaf": True, "owner": "Node0"},
        {"token": "fx00004", "kind": "method", "edit": "unchanged", "leaf": False, "owner": "Node0_1"},
    ],
    "tables": [
        {"symbol": "fx00010", "real": True, "kind": "fields", "struct": "S0_0", "stride": 16, "entries": {"v1": 2, "v2": 2}},
        {"symbol": "fx00011", "real": False, "kind": "status_codes", "stride": 16, "entries": 3},
    ],
    "layouts": {
        "v1": {"S0_0": {"fields": [{"name": "f_a", "offset": 0}, {"name": "f_b", "offset": 8}]}},
    },
}


class ScorerTests(unittest.TestCase):
    def test_reads_publics_with_and_without_the_function_flag(self):
        at = score.load_publics(map_text([("fx00001", 0x1000, True), ("fx00010", 0x5000, False)]))
        self.assertEqual(at, {0x1000: {"fx00001"}, 0x5000: {"fx00010"}})

    def test_keys_methods_by_class(self):
        self.assertEqual(score.key_of("?fx00004@Node0_1@@UEAAHH@Z"), ("fx00004", "Node0_1"))
        self.assertEqual(score.key_of("??$fx00007@$0A@@@YAHH@Z"), ("fx00007", ""))
        self.assertEqual(score.key_of("fx00001"), ("fx00001", ""))
        self.assertIsNone(score.key_of("main"))

    def test_match_outcomes_per_label_and_coverage(self):
        old = score.load_publics(map_text([
            ("fx00001", 0x1000, True), ("fx00002", 0x1010, True), ("fx00003", 0x1020, True),
            ("?fx00004@Node0@@UEAAHH@Z", 0x1030, True), ("?fx00004@Node0_1@@UEAAHH@Z", 0x1040, True),
        ]))
        new = score.load_publics(map_text([
            ("fx00001", 0x2000, True), ("fx00002", 0x2010, True),
            ("?fx00004@Node0@@UEAAHH@Z", 0x2030, True), ("?fx00004@Node0_1@@UEAAHH@Z", 0x2040, True),
        ]))
        report = {"matches": [
            {"old_rva": 0x1000, "new_rva": 0x2000, "reason": "exact_fingerprint"},
            {"old_rva": 0x1010, "new_rva": 0x2000, "reason": "call_graph_wave"},
            {"old_rva": 0x1020, "new_rva": None, "reason": "unmatched"},
            {"old_rva": 0x1040, "new_rva": 0x2030, "reason": "exact_rtti_slot"},
        ]}
        result = score.score_match(report, old, new, ORACLE)
        self.assertEqual(result["by_label"]["constant/unchanged/frame"], {"correct": 1})
        self.assertEqual(result["by_label"]["constant/changed/frame"], {"wrong": 1})
        self.assertEqual(result["by_label"]["constant/removed/frame"], {"rightly_unmatched": 1})
        self.assertEqual(result["by_label"]["method/unchanged/frame"], {"wrong": 1})
        self.assertEqual(result["coverage"]["method/leaf"], {"not_listed": 1})
        self.assertEqual(result["coverage"]["constant/frame"], {"listed": 3})
        self.assertEqual(result["failing_wrong"], 1)  # the exact_rtti_slot one

    def test_folded_symbols_share_one_match_and_only_their_common_attributes(self):
        old = {16: {"fx00001", "fx00002"}, 32: {"fx00003", "?fx00004@Node0@@UEAAHH@Z"}}
        report = {"matches": [
            {"old_rva": 16, "new_rva": 64, "reason": "call_graph_wave"},
            {"old_rva": 32, "reason": "ambiguous"},
        ]}
        result = score.score_match(report, old, {64: {"fx00002"}}, ORACLE)
        self.assertEqual(result["by_label"], {
            "constant/mixed/frame": {"correct": 1},
            "mixed/mixed/mixed": {"rightly_unmatched": 1},
        })
        self.assertEqual(result["coverage"]["constant/frame"], {"listed": 3})
        self.assertEqual(result["coverage"]["method/leaf"], {"listed": 1})
        self.assertEqual(result["by_fixture_reason"]["ambiguous"], {"rightly_unmatched": 1})

    def test_removed_token_is_never_a_rename_or_rescued_by_a_linker_alias(self):
        report = {"matches": [
            {"old_rva": 16, "new_rva": 64, "reason": "exact_fingerprint"},
            {"old_rva": 32, "new_rva": 80, "reason": "call_graph_wave"},
            {"old_rva": 48, "new_rva": 96, "reason": "layout_order"},
        ]}
        old = {16: {"fx00003"}, 32: {"fx00001", "helper"}, 48: {"other1"}}
        new = {64: {"fx00002"}, 80: {"helper"}, 96: {"other2"}}
        result = score.score_match(report, old, new, ORACLE)
        self.assertEqual(result["failing_wrong"], 1)
        self.assertEqual(result["by_fixture_reason"], {
            "exact_fingerprint": {"wrong": 1}, "call_graph_wave": {"wrong": 1},
        })
        self.assertEqual(result["by_reason"]["layout_order"], {"renamed": 1})
        self.assertEqual([r["old_rva"] for r in result["wrong_examples"]], ["0x10", "0x20"])

    def test_folded_cli_score_is_independent_of_python_hash_seed(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            for version in ("v1", "v2"):
                path = root / "private" / version
                path.mkdir(parents=True)
                (path / "fixture.map").write_text(map_text([
                    ("fx00001", 16, True), ("fx00002", 16, True), ("fx00003", 16, True)
                ]), encoding="utf-8")
            (root / "private/oracle.json").write_text(json.dumps(ORACLE), encoding="utf-8")
            report = root / "report.json"
            report.write_text(json.dumps({"matches": [
                {"old_rva": 16, "new_rva": 16, "reason": "exact_fingerprint"},
            ]}), encoding="utf-8")
            cmd = [sys.executable, str(BENCH / "score_fixture.py"), "match", str(root), str(report)]
            scores = [subprocess.check_output([*cmd, "--json"], env={**os.environ, "PYTHONHASHSEED": seed})
                      for seed in ("1", "2", "83")]
            self.assertEqual(len(set(scores)), 1)
            self.assertEqual(json.loads(scores[0])["by_label"], {"constant/mixed/frame": {"correct": 1}})
            self.assertIn("rightly_unmatched", subprocess.check_output(cmd, text=True))

    def test_reflection_clusters_and_entries(self):
        at = score.load_publics(map_text([("fx00010", 0x5000, False), ("fx00011", 0x5020, False)]))
        scan = {"clusters": [
            {"kind": "table", "registrar_rva": 0x5000, "entries": [
                {"field_name": "f_a", "offset": 0, "site_rva": 0x5000},
                {"field_name": "f_b", "offset": 4, "site_rva": 0x5010},
                {"field_name": "st_x", "offset": 400, "site_rva": 0x5020},
            ]},
            {"kind": "table", "registrar_rva": 0x5030, "entries": []},
            {"kind": "table", "registrar_rva": 0x9000, "entries": []},
        ]}
        result = score.score_reflection(scan, at, ORACLE, "v1")
        self.assertEqual(result["clusters"], {
            "clusters_on_real_tables": 1, "clusters_on_decoy_status_codes": 1, "clusters_on_other_data": 1,
        })
        self.assertEqual(result["entries"], {"entry_correct": 1, "entry_wrong": 1, "entry_on_decoy": 1})
        self.assertEqual(result["real_tables_found"], 1)
        self.assertAlmostEqual(result["precision"], 1 / 3)


if __name__ == "__main__":
    unittest.main()
