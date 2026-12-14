"""Tests for the map-file scorer of `registries` reports (N12, Godot measurement)."""

import importlib.util
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "scripts" / "benchmark"))
SCRIPT = REPO_ROOT / "scripts" / "benchmark" / "score_registry.py"
spec = importlib.util.spec_from_file_location("score_registry", SCRIPT)
score_registry = importlib.util.module_from_spec(spec)
spec.loader.exec_module(score_registry)

MAP = """\
 Preferred load address is 0000000140000000

  Address         Publics by Value              Rva+Base               Lib:Object

 0001:00000000       ?add_child@Node@@QEAAXPEAV1@@Z      0000000140001000 f   node.obj
 0001:00000020       ?get_name@Node@@QEBA?AVStringName@@XZ 0000000140001020 f   node.obj
 0001:00000040       ?shared@@YAXXZ                       0000000140001040 f   misc.obj
 0001:00000040       ?folded_twin@@YAXXZ                  0000000140001040 f   misc.obj
"""


class ScoreRegistryTest(unittest.TestCase):
    def test_pairs_are_correct_wrong_or_unscored(self):
        at = score_registry.load_map(MAP)
        report = {
            "functions": [
                {"name": "add_child", "target": 0x1000},
                {"name": "GET_NAME", "target": 0x1020},
                {"name": "folded_twin", "target": 0x1040},
                {"name": "remove_child", "target": 0x1000},
                {"name": "anything", "target": 0x9000},
                {"name": None, "name_hash": 77, "target": 0x1000},
            ]
        }
        result = score_registry.score(report, at)
        self.assertEqual(result["counts"], {"correct": 3, "wrong": 1, "unscored": 2})
        self.assertEqual(result["wrong"][0]["name"], "remove_child")

    def test_own_name_reads_the_first_part_of_a_decorated_name(self):
        self.assertEqual(score_registry.own_name("?add_child@Node@@QEAAX@Z"), "add_child")
        self.assertEqual(score_registry.own_name("_plain_c"), "plain_c")


if __name__ == "__main__":
    unittest.main()
