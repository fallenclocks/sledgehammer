"""Tests for the Phase 3 two-build C++ RTTI + World singleton benchmark fixture."""

import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock


REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPT = REPO_ROOT / "scripts" / "benchmark" / "rtti_benchmark.py"
spec = importlib.util.spec_from_file_location("rtti_benchmark", SCRIPT)
bench = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bench)

MSVC_AVAILABLE = bench.msvc_available()


def _make_synthetic_oracle(
    *,
    entity_health: tuple[int, int] = (0x08, 0x10),
    player_armor: tuple[int, int] = (0x10, 0x20),
    player_ammo: tuple[int, int] = (0x14, 0x24),
    player_stamina_cap: tuple[int, int] = (0x70, 0x88),
    horse_stamina: tuple[int, int] = (0x10, 0x18),
    world_player: tuple[int, int] = (0x08, 0x10),
    world_horse: tuple[int, int] = (0x10, 0x18),
) -> dict:
    def build_entry(idx: int) -> dict:
        return {
            "exe_sha256": f"{idx + 1}" * 64,
            "layout": {
                "build": "v1" if idx == 0 else "v2",
                "classes": {
                    "Entity": {
                        "size": 16 if idx == 0 else 24,
                        "fields": {
                            "health": {"offset": entity_health[idx], "size": 4, "type_tag": "f32"},
                        },
                    },
                    "Player": {
                        "size": 120 if idx == 0 else 144,
                        "base": "Entity",
                        "fields": {
                            "health": {"offset": entity_health[idx], "size": 4, "type_tag": "f32"},
                            "armor": {"offset": player_armor[idx], "size": 4, "type_tag": "f32"},
                            "ammo": {"offset": player_ammo[idx], "size": 4, "type_tag": "i32"},
                            "stamina_cap": {"offset": player_stamina_cap[idx], "size": 4, "type_tag": "i32"},
                        },
                    },
                    "Horse": {
                        "size": 24 if idx == 0 else 32,
                        "base": "Entity",
                        "fields": {
                            "health": {"offset": entity_health[idx], "size": 4, "type_tag": "f32"},
                            "stamina": {"offset": horse_stamina[idx], "size": 4, "type_tag": "f32"},
                        },
                    },
                    "World": {
                        "size": 24 if idx == 0 else 32,
                        "fields": {
                            "player": {"offset": world_player[idx], "size": 8, "type_tag": "ptr"},
                            "horse": {"offset": world_horse[idx], "size": 8, "type_tag": "ptr"},
                        },
                    },
                },
            },
        }

    return {
        "schema": "sledgehammer.rtti_oracle/1",
        "builds": {
            "v1": build_entry(0),
            "v2": build_entry(1),
        },
    }


class RttiBenchmarkOfflineTests(unittest.TestCase):
    def test_source_files_exist_and_follow_clean_room_structure(self):
        layout_hpp = bench.LAYOUT_SOURCE.read_text(encoding="utf-8")
        fixture_cpp = bench.FIXTURE_SOURCE.read_text(encoding="utf-8")
        oracle_cpp = bench.ORACLE_SOURCE.read_text(encoding="utf-8")

        for expected in (
            "namespace sh_rtti",
            "class Entity",
            "class Player : public Entity",
            "class Horse : public Entity",
            "class World",
            "BUILD_V2",
            "TakeDamage",
            "Speed",
            "Tick",
        ):
            self.assertIn(expected, layout_hpp)

        for expected in (
            "g_world",
            "__declspec(noinline)",
            'extern "C" __declspec(dllexport)',
            "ep01",
            "ep02",
            "ep03",
            "ep04",
        ):
            self.assertIn(expected, fixture_cpp)

        # Fixture must not contain string literals leaking oracle or field names.
        for forbidden in ('"oracle"', '"health"', '"armor"', '"ammo"', '"stamina_cap"', '"stamina"'):
            self.assertNotIn(forbidden, fixture_cpp)
            self.assertNotIn(forbidden, layout_hpp)

        self.assertIn("--reflection", oracle_cpp)
        self.assertIn("BUILD_V2", oracle_cpp)

    def test_leakage_checker_and_rtti_checker(self):
        clean_rtti = (
            b"\x00.?AVEntity@sh_rtti@@\x00"
            b".?AVPlayer@sh_rtti@@\x00"
            b".?AVHorse@sh_rtti@@\x00"
            b".?AVWorld@sh_rtti@@\x00"
        )
        bench.check_no_oracle_leakage(clean_rtti, "clean_rtti")
        bench.check_rtti_present(clean_rtti, "clean_rtti")

        for leaked in (b"oracle", b"health", b"armor", b"ammo", b"stamina_cap"):
            with self.assertRaisesRegex(ValueError, "oracle leakage"):
                bench.check_no_oracle_leakage(clean_rtti + leaked, "leaked_ascii")
            with self.assertRaisesRegex(ValueError, "UTF-16LE"):
                bench.check_no_oracle_leakage(
                    clean_rtti + leaked.decode("ascii").encode("utf-16-le"),
                    "leaked_utf16",
                )

        with self.assertRaisesRegex(ValueError, "missing expected MSVC RTTI"):
            bench.check_rtti_present(b".?AVPlayer@sh_rtti@@", "incomplete_rtti")

    def test_check_layout_synthetic_valid_and_invalid(self):
        valid = _make_synthetic_oracle()
        result = bench.check_layout(valid)
        self.assertTrue(result["ok"])
        self.assertEqual(result["shifts"]["Entity::health"]["delta"], 8)
        self.assertEqual(result["shifts"]["Player::armor"]["delta"], 16)
        self.assertEqual(result["shifts"]["Player::stamina_cap"]["v1_offset"], 0x70)
        self.assertEqual(result["shifts"]["Player::stamina_cap"]["v2_offset"], 0x88)
        self.assertEqual(result["shifts"]["World::player"]["delta"], 8)

        # CLI check-layout subcommand works offline on synthetic oracle.json
        with tempfile.TemporaryDirectory() as tmp:
            oracle_path = Path(tmp) / "oracle.json"
            bench.save_json(oracle_path, valid)
            proc = subprocess.run(
                [sys.executable, str(SCRIPT), "check-layout", str(oracle_path)],
                capture_output=True,
                text=True,
                check=True,
            )
            parsed = json.loads(proc.stdout)
            self.assertTrue(parsed["ok"])

        # Unshifted World::player must fail
        unshifted_world = _make_synthetic_oracle(world_player=(0x08, 0x08))
        with self.assertRaisesRegex(ValueError, "World::player"):
            bench.check_layout(unshifted_world)

        # stamina_cap failing <= 0x74 / <= 0x7F -> >= 0x88 / >= 0x80 boundary must fail
        bad_v1_stamina = _make_synthetic_oracle(player_stamina_cap=(0x78, 0x90))
        with self.assertRaisesRegex(ValueError, "stamina_cap"):
            bench.check_layout(bad_v1_stamina)

        bad_v2_stamina = _make_synthetic_oracle(player_stamina_cap=(0x70, 0x84))
        with self.assertRaisesRegex(ValueError, "stamina_cap"):
            bench.check_layout(bad_v2_stamina)

    def test_find_msvc_env_unavailable_on_non_windows(self):
        with mock.patch.object(bench.os, "name", "posix"):
            with self.assertRaises(bench.MSVCUnavailable):
                bench.find_msvc_env()


@unittest.skipUnless(MSVC_AVAILABLE, "MSVC cl.exe not available on this host")
class RttiBenchmarkMsvcTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        cls.root = Path(temp.name).resolve() / "rtti_bench"
        cls.oracle = bench.prepare(cls.root)

    def test_v1_and_v2_binaries_have_rtti_exports_and_zero_leaks(self):
        v1_info = self.oracle["builds"]["v1"]
        v2_info = self.oracle["builds"]["v2"]
        self.assertNotEqual(v1_info["exe_sha256"], v2_info["exe_sha256"])

        for version, info in (("v1", v1_info), ("v2", v2_info)):
            exe_path = self.root / info["exe"]
            self.assertTrue(exe_path.is_file())
            raw = exe_path.read_bytes()

            bench.check_no_oracle_leakage(raw, version)
            for forbidden in (
                b"oracle",
                b"health",
                b"armor",
                b"ammo",
                b"stamina_cap",
                b"stamina",
            ):
                self.assertNotIn(forbidden, raw, f"found {forbidden!r} in {version}")
                self.assertNotIn(
                    forbidden.decode("ascii").encode("utf-16-le"),
                    raw,
                    f"found UTF-16LE {forbidden!r} in {version}",
                )

            for rtti_sym in (
                b".?AVEntity@sh_rtti@@",
                b".?AVPlayer@sh_rtti@@",
                b".?AVHorse@sh_rtti@@",
                b".?AVWorld@sh_rtti@@",
            ):
                self.assertIn(rtti_sym, raw, f"missing RTTI {rtti_sym!r} in {version}")

            rvas = bench.extract_entrypoint_rvas(exe_path)
            self.assertEqual(set(rvas), {"ep01", "ep02", "ep03", "ep04"})
            self.assertEqual(len(set(rvas.values())), 4)

            # Compiled fixture runs cleanly and exits 0.
            proc = subprocess.run([str(exe_path)], capture_output=True, text=True, check=False)
            self.assertEqual(proc.returncode, 0, f"{version} fixture failed: {proc.stderr}")

    def test_stamina_cap_crosses_boundary_and_check_layout_cli_passes(self):
        v1_classes = self.oracle["builds"]["v1"]["layout"]["classes"]
        v2_classes = self.oracle["builds"]["v2"]["layout"]["classes"]

        stam_v1 = v1_classes["Player"]["fields"]["stamina_cap"]["offset"]
        stam_v2 = v2_classes["Player"]["fields"]["stamina_cap"]["offset"]
        self.assertLessEqual(stam_v1, 0x74)
        self.assertLessEqual(stam_v1, 0x7F)
        self.assertGreaterEqual(stam_v2, 0x88)
        self.assertGreaterEqual(stam_v2, 0x80)

        oracle_path = self.root / "private" / "oracle.json"
        proc = subprocess.run(
            [sys.executable, str(SCRIPT), "check-layout", str(oracle_path)],
            capture_output=True,
            text=True,
            check=True,
        )
        summary = json.loads(proc.stdout)
        self.assertTrue(summary["ok"])
        for key in (
            "Entity::health",
            "Player::armor",
            "Player::ammo",
            "Player::stamina_cap",
            "Horse::stamina",
            "World::player",
            "World::horse",
        ):
            self.assertGreater(summary["shifts"][key]["delta"], 0)

    def test_reflection_jsonl_and_blind_manifest(self):
        for version in bench.BUILDS:
            info = self.oracle["builds"][version]
            refl_path = self.root / "private" / version / "install" / "data" / "reflection.jsonl"
            self.assertTrue(refl_path.is_file())
            lines = refl_path.read_text(encoding="utf-8").splitlines()
            self.assertGreaterEqual(len(lines), 9)

            by_pair = {}
            for line in lines:
                rec = json.loads(line)
                self.assertEqual(
                    set(rec),
                    {"class_name", "field_name", "offset", "size", "type_tag"},
                )
                by_pair[(rec["class_name"], rec["field_name"])] = rec

            classes = info["layout"]["classes"]
            for cls_name, field_name in bench.REQUIRED_SHIFT_FIELDS:
                expected = classes[cls_name]["fields"][field_name]
                actual = by_pair[(cls_name, field_name)]
                self.assertEqual(actual["offset"], expected["offset"])
                self.assertEqual(actual["size"], expected["size"])
                self.assertEqual(actual["type_tag"], expected["type_tag"])

        manifest_path = self.root / "blind" / "manifest.json"
        self.assertEqual({p.name for p in (self.root / "blind").iterdir()}, {"manifest.json"})
        manifest_text = manifest_path.read_text(encoding="utf-8")
        for secret in (
            "Entity",
            "Player",
            "Horse",
            "World",
            "health",
            "armor",
            "ammo",
            "stamina_cap",
            "stamina",
            "oracle",
            "offset",
        ):
            self.assertNotIn(secret, manifest_text)
        manifest = bench.load_json(manifest_path)
        self.assertEqual(set(manifest["builds"]), {"v1", "v2"})
        self.assertEqual(
            manifest["builds"]["v1"]["exe_sha256"],
            self.oracle["builds"]["v1"]["exe_sha256"],
        )
        self.assertEqual(
            manifest["builds"]["v2"]["exe_sha256"],
            self.oracle["builds"]["v2"]["exe_sha256"],
        )


if __name__ == "__main__":
    unittest.main()
