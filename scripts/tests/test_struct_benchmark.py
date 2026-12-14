"""Tests for the leak-free two-build struct-discovery benchmark."""

import importlib.util
import json
import os
import tempfile
import unittest
from pathlib import Path


REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPT = REPO_ROOT / "scripts" / "benchmark" / "struct_benchmark.py"
spec = importlib.util.spec_from_file_location("struct_benchmark", SCRIPT)
bench = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bench)


def _find_discover_tool() -> Path | None:
    env_tool = os.environ.get("SLEDGEHAMMER_BENCH_TOOL")
    if env_tool:
        candidate = Path(env_tool).resolve()
        if candidate.is_file():
            return candidate
    suffix = ".exe" if os.name == "nt" else ""
    for profile in ("release", "debug"):
        candidate = REPO_ROOT / "target" / profile / f"sledgehammer-discover{suffix}"
        if candidate.is_file():
            return candidate
    return None


# The fixture is compiled for the host, and `index` reads PE images only, so the
# native baseline runs on Windows. CI's Windows match-oracle job sets
# SLEDGEHAMMER_BENCH_REQUIRE=1, which turns a missing tool into a failure.
DISCOVER_TOOL = _find_discover_tool() if os.name == "nt" else None
REQUIRE_NATIVE_BASELINE = os.environ.get("SLEDGEHAMMER_BENCH_REQUIRE") == "1"


class StructBenchmarkTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        cls.root = Path(temp.name).resolve() / "struct_bench"
        if REQUIRE_NATIVE_BASELINE and DISCOVER_TOOL is None:
            raise AssertionError(
                "SLEDGEHAMMER_BENCH_REQUIRE=1 but no sledgehammer-discover was found "
                "(or this is not Windows)"
            )
        cls.oracle = bench.prepare(cls.root, tool=DISCOVER_TOOL, native=DISCOVER_TOOL is not None)
        cls.blind = cls.root / "blind"
        cls.private = cls.root / "private"

    def _perfect_structure2(self) -> dict:
        builds = {}
        for version in bench.BUILDS:
            o_build = self.oracle["builds"][version]
            hyps = []
            for fn_spec in o_build["functions"].values():
                for exp in fn_spec["expected"]:
                    hyps.append(
                        {
                            "function": fn_spec["rva"],
                            "owner": exp["owner"],
                            "path": list(exp["path"]),
                            "offset": exp["offset"],
                            "width": exp["width"],
                            "kind": exp["kinds"][0],
                            "value_kind": exp["value_kind"],
                        }
                    )
            builds[version] = {
                "build": o_build["exe_sha256"],
                "hypotheses": hyps,
            }
        return {
            "schema": "sledgehammer.structure/2",
            "provider": "synthetic_test",
            "version": "1",
            "builds": builds,
        }

    def test_distinct_binaries_and_zero_oracle_leakage(self):
        v1_exe = self.root / self.oracle["builds"]["v1"]["exe"]
        v2_exe = self.root / self.oracle["builds"]["v2"]["exe"]
        self.assertTrue(v1_exe.is_file())
        self.assertTrue(v2_exe.is_file())
        self.assertNotEqual(
            self.oracle["builds"]["v1"]["exe_sha256"],
            self.oracle["builds"]["v2"]["exe_sha256"],
        )
        for label, exe_path in (("v1", v1_exe), ("v2", v2_exe)):
            raw = exe_path.read_bytes()
            bench.check_no_oracle_leakage(raw, label)
            for forbidden in (
                b"oracle",
                b"health",
                b"armor",
                b"mana",
                b"decoy",
                b"stamina",
                b"Weather",
                b"SubStats",
                b"Actor",
                b"crit_rate",
            ):
                self.assertNotIn(forbidden, raw, f"found {forbidden!r} in {label}")

    def test_layout_shifts_and_same_offset_decoy(self):
        v1_actor = self.oracle["builds"]["v1"]["layout"]["structs"]["Actor"]["fields"]
        v2_actor = self.oracle["builds"]["v2"]["layout"]["structs"]["Actor"]["fields"]
        v1_weather = self.oracle["builds"]["v1"]["layout"]["structs"]["Weather"]["fields"]
        v2_weather = self.oracle["builds"]["v2"]["layout"]["structs"]["Weather"]["fields"]

        self.assertLessEqual(v1_actor["mana"]["offset"], 0x74)
        self.assertGreaterEqual(v2_actor["mana"]["offset"], 0x88)
        self.assertEqual(v2_actor["health"]["offset"] - v1_actor["health"]["offset"], 0x10)
        self.assertEqual(v1_actor["health"]["offset"], v1_weather["wind"]["offset"])
        self.assertNotEqual(v2_actor["health"]["offset"], v2_weather["wind"]["offset"])
        self.assertEqual(v1_actor["sub"]["value_kind"], "pointer")
        self.assertEqual(v1_actor["vec4"]["value_kind"], "vector")

    def test_wind_utf16_exemption(self):
        bench.check_no_oracle_leakage("Windows\0RtlVirtualUnwind\0".encode("utf-16-le"), "std_utf16")
        with self.assertRaisesRegex(ValueError, "UTF-16LE"):
            bench.check_no_oracle_leakage("Weather::wind\0".encode("utf-16-le"), "leak_utf16")

    def test_blind_manifest_contains_no_oracle_fields(self):
        self.assertEqual({p.name for p in self.blind.iterdir()}, {"manifest.json"})
        raw_text = (self.blind / "manifest.json").read_text(encoding="utf-8")
        for secret in (
            "Actor",
            "Weather",
            "SubStats",
            "health",
            "armor",
            "mana",
            "decoy",
            "crit_rate",
            "wind",
            "offset",
        ):
            self.assertNotIn(secret, raw_text)
        manifest = bench.load_json(self.blind / "manifest.json")
        self.assertEqual(set(manifest["builds"]), {"v1", "v2"})
        for version in bench.BUILDS:
            b = manifest["builds"][version]
            self.assertEqual(b["exe_sha256"], self.oracle["builds"][version]["exe_sha256"])
            self.assertEqual([f["id"] for f in b["functions"]], list(bench.FUNC_IDS))
            self.assertTrue(all(f["target_param_index"] == 0 for f in b["functions"]))

    def test_score_perfect_and_decoy_negative_control(self):
        # Include legitimate f05 2nd-param (param_index=1) access + legacy alias tolerance.
        perfect = self._perfect_structure2()
        for version in bench.BUILDS:
            f05_rva = self.oracle["builds"][version]["functions"]["f05"]["rva"]
            perfect["builds"][version]["hypotheses"].append(
                {
                    "function": f05_rva,
                    "owner": {"kind": "param", "index": 1, "evidence": "decompiler_param"},
                    "path": [],
                    "offset": 0,
                    "width": 16,
                    "kind": "write",
                    "value_kind": "vec16",
                }
            )
            for hyp in perfect["builds"][version]["hypotheses"]:
                if hyp["value_kind"] == "pointer":
                    hyp["value_kind"] = "ptr"  # backwards alias check

        perfect_path = self.root / "perfect_pred.json"
        bench.save_json(perfect_path, perfect)
        perfect_score = bench.score(self.root, perfect_path)

        self.assertEqual(perfect_score["exact_matches"], 22)
        self.assertEqual(perfect_score["wrong_assignments"], 0)
        self.assertEqual(perfect_score["decoy_wrong_assignments"], 0)
        self.assertEqual(perfect_score["abstentions"], 0)
        self.assertEqual(perfect_score["conflicts"], 0)
        self.assertEqual(perfect_score["precision"], 1.0)
        self.assertEqual(perfect_score["coverage"], 1.0)
        self.assertEqual(
            perfect_score["cross_build_shift_matches"],
            perfect_score["total_shifts"],
        )

        # Negative control: misassign Weather::wind (f07) to Actor in v1 and
        # swap Actor::health (f01) to Actor::decoy_count offset in v2.
        bad = self._perfect_structure2()
        v1_f07 = self.oracle["builds"]["v1"]["functions"]["f07"]["rva"]
        for hyp in bad["builds"]["v1"]["hypotheses"]:
            if hyp["function"] == v1_f07:
                hyp["owner"] = "Actor"  # Wrong same-offset owner decoy!

        v2_f01 = self.oracle["builds"]["v2"]["functions"]["f01"]["rva"]
        v2_decoy_off = self.oracle["builds"]["v2"]["layout"]["structs"]["Actor"]["fields"][
            "decoy_count"
        ]["offset"]
        for hyp in bad["builds"]["v2"]["hypotheses"]:
            if hyp["function"] == v2_f01:
                hyp["offset"] = v2_decoy_off  # Wrong equal-width decoy!

        bad_path = self.root / "bad_decoy_pred.json"
        bench.save_json(bad_path, bad)
        bad_score = bench.score(self.root, bad_path)

        self.assertEqual(bad_score["exact_matches"], 20)
        self.assertEqual(bad_score["wrong_assignments"], 2)
        self.assertGreater(bad_score["decoy_wrong_assignments"], 0)
        self.assertEqual(bad_score["decoy_wrong_assignments"], 2)
        self.assertLess(bad_score["precision"], 1.0)
        self.assertLess(bad_score["cross_build_shift_matches"], perfect_score["total_shifts"])

    def test_score_raw_structure2_and_abstain_conflicts(self):
        raw_builds = {}
        for version in bench.BUILDS:
            o_build = self.oracle["builds"][version]
            funcs = []
            for fid, fn_spec in o_build["functions"].items():
                sites = []
                for idx, exp in enumerate(fn_spec["expected"]):
                    sites.append(
                        {
                            "site_rva": fn_spec["rva"] + 4 + idx * 4,
                            "access": exp["kinds"][0],
                            "width": exp["width"],
                            "value_kind": exp["value_kind"],
                            "owner": {
                                "kind": "param",
                                "index": 0,
                                "evidence": "decompiler_param",
                            },
                            "deref_path": list(exp["path"]),
                            "offset": exp["offset"],
                            "indexed": False,
                            "alternatives": [],
                            "limitations": [],
                        }
                    )
                if fid == "f05":
                    # Second parameter access must NOT be counted as wrong assignment.
                    sites.append(
                        {
                            "site_rva": fn_spec["rva"] + 0x20,
                            "access": "write",
                            "width": 16,
                            "value_kind": "vector",
                            "owner": {
                                "kind": "param",
                                "index": 1,
                                "evidence": "decompiler_param",
                            },
                            "deref_path": [],
                            "offset": 0,
                            "indexed": False,
                            "alternatives": [],
                            "limitations": [],
                        }
                    )
                    # Address-only op must be skipped.
                    sites.append(
                        {
                            "site_rva": fn_spec["rva"] + 0x24,
                            "access": "address",
                            "width": 0,
                            "value_kind": "pointer",
                            "owner": {"kind": "param", "index": 0, "evidence": "decompiler_param"},
                            "deref_path": [],
                            "offset": 0x18,
                            "indexed": False,
                            "alternatives": [],
                            "limitations": [],
                        }
                    )
                funcs.append(
                    {
                        "entry_rva": fn_spec["rva"],
                        "status": "ok",
                        "sites": sites,
                        "calls": [],
                    }
                )
            raw_builds[version] = {
                "schema": "sledgehammer.structure/2",
                "build": o_build["exe_sha256"],
                "provider": "ghidra.pcode",
                "functions": funcs,
            }

        # Single-build raw structure/2 scoring
        v1_raw_path = self.root / "raw_v1.json"
        bench.save_json(v1_raw_path, raw_builds["v1"])
        v1_score = bench.score(self.root, v1_raw_path)
        self.assertEqual(v1_score["exact_matches"], 11)
        self.assertEqual(v1_score["wrong_assignments"], 0)
        self.assertEqual(v1_score["precision"], 1.0)

        # Multi-build structure_eval/2 with abstained conflict on v2 f03
        for fn in raw_builds["v2"]["functions"]:
            if fn["entry_rva"] == self.oracle["builds"]["v2"]["functions"]["f03"]["rva"]:
                fn["status"] = "incomplete"
                fn["sites"] = [
                    {
                        "site_rva": fn["entry_rva"] + 8,
                        "access": "read",
                        "width": 4,
                        "value_kind": "float",
                        "owner": {"kind": "unknown", "evidence": "unknown"},
                        "deref_path": [],
                        "offset": 0,
                        "indexed": False,
                        "alternatives": [
                            {"owner": {"kind": "param", "index": 0, "evidence": "decompiler_param"}, "deref_path": [], "offset": 0x14, "indexed": False},
                            {"owner": {"kind": "param", "index": 0, "evidence": "decompiler_param"}, "deref_path": [], "offset": 0x10, "indexed": False},
                        ],
                        "limitations": ["phi_alternatives"],
                    }
                ]
        bundle_path = self.root / "raw_bundle.json"
        bench.save_json(
            bundle_path,
            {"schema": "sledgehammer.structure_eval/2", "builds": raw_builds},
        )
        bundle_score = bench.score(self.root, bundle_path)
        self.assertEqual(bundle_score["exact_matches"], 20)
        self.assertEqual(bundle_score["abstentions"], 2)
        self.assertEqual(bundle_score["conflicts"], 1)
        self.assertEqual(bundle_score["wrong_assignments"], 0)
        self.assertEqual(bundle_score["precision"], 1.0)
        self.assertEqual(bundle_score["cross_build_shift_matches"], 9)

    def test_score_rejects_bad_build_or_unknown_rva(self):
        bad = self._perfect_structure2()
        bad["builds"]["v1"]["build"] = "0" * 64
        path = self.root / "stale_pred.json"
        bench.save_json(path, bad)
        with self.assertRaisesRegex(ValueError, "digest mismatch"):
            bench.score(self.root, path)

        bad2 = self._perfect_structure2()
        bad2["builds"]["v1"]["hypotheses"][0]["function"] = 0x12345678
        path2 = self.root / "unknown_rva_pred.json"
        bench.save_json(path2, bad2)
        with self.assertRaisesRegex(ValueError, "unknown function RVA"):
            bench.score(self.root, path2)

        with self.assertRaises(FileExistsError):
            bench.prepare(self.root)

    @unittest.skipUnless(
        DISCOVER_TOOL is not None,
        "set SLEDGEHAMMER_BENCH_TOOL or build sledgehammer-discover to run native baseline test",
    )
    def test_native_baseline(self):
        baseline_path = self.private / "native_baseline.json"
        self.assertTrue(baseline_path.is_file())
        baseline = bench.load_json(baseline_path)
        metrics = baseline["metrics"]

        self.assertEqual(metrics["wrong_assignments"], 0)
        self.assertEqual(metrics["decoy_wrong_assignments"], 0)
        self.assertEqual(metrics["precision"], 1.0)
        self.assertGreater(metrics["abstentions"], 0)
        self.assertGreater(metrics["cross_build_shift_matches"], 0)
        self.assertEqual(metrics["cross_build_shift_matches"], 6)

        for version in bench.BUILDS:
            pkts = baseline["builds"][version]["packets"]
            # Clean functions f01 (Actor::health) and f02 (Actor::mana) succeed.
            for clean_fid in ("f01", "f02"):
                nat = pkts[clean_fid]["native"]
                self.assertEqual(nat["issues"], [])
                self.assertGreaterEqual(len(nat["fields"]), 1)
            # Helper-calling f03 hits Issue::Unfollowed and abstains.
            f03_nat = pkts["f03"]["native"]
            self.assertIn("unfollowed", f03_nat["issues"])
            self.assertEqual(f03_nat["fields"], [])

        scored = bench.score(self.root, baseline_path)
        self.assertEqual(scored["exact_matches"], metrics["exact_matches"])
        self.assertEqual(scored["delta_vs_native"]["exact_matches"], 0)


if __name__ == "__main__":
    unittest.main()
