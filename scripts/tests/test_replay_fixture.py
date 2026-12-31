"""Checks for repeatable static scoring. No compiler or game needed."""
import copy
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "benchmark"))
import replay_fixture as replay


def build(root, **_):
    for version in replay.fixture.BUILDS:
        directory = root / "private" / version
        directory.mkdir()
        for name in (replay.fixture.EXE_NAME, replay.fixture.MAP_NAME):
            (directory / name).write_bytes(version.encode())


class StaticReplay(unittest.TestCase):
    def test_wrong_build_incomplete_report_and_reused_address_are_errors(self):
        builds = {"v1": "a", "v2": "b"}
        good = {
            "schema": "sledgehammer.match-builds/1", "old_build": "a", "new_build": "b",
            "counts": {"old_functions": 2, "matched_total": 2},
            "matches": [{"old_rva": 16, "new_rva": 32}, {"old_rva": 32, "new_rva": 48}],
        }
        replay.check_match(good, builds)
        for key, value in [("new_build", "a"), ("old_build", "c"), ("schema", "stale"),
                           ("matches", good["matches"][:1])]:
            with self.subTest(key=key), self.assertRaises(ValueError):
                replay.check_match({**good, key: value}, builds)
        for key in ("old_rva", "new_rva"):
            bad = copy.deepcopy(good)
            bad["matches"][1][key] = good["matches"][0][key]
            with self.subTest(key=key), self.assertRaises(ValueError):
                replay.check_match(bad, builds)

    def test_compare_reports_even_when_counts_agree(self):
        first = {"functions": {"correct": 2}, "files": {"match.json": "a"}}
        different = dict(first, files={"match.json": "b"})
        with tempfile.TemporaryDirectory() as work, patch.object(replay.fixture, "build", build):
            for second, baseline in ((first, different), (different, first)):
                with patch.object(replay, "analyze", side_effect=[first, second, baseline]) as analyze:
                    root = Path(work) / second["files"]["match.json"]
                    row = replay.replay(root, [Path("current"), Path("other")], "plain", 5, 1)
                    self.assertIs(row["repeated"], second == first)
                    self.assertIs(row["comparison_equal"], baseline == first)
                    self.assertEqual([c.args[1] for c in analyze.call_args_list],
                                     [Path("current"), Path("current"), Path("other")])
                    self.assertEqual(len({c.args[2] for c in analyze.call_args_list}), 3)
                    self.assertEqual(len({c.args[-1] for c in analyze.call_args_list}), 3)

    def test_changed_answer_key_invalidates_the_run(self):
        def change(root, *_):
            (root / "private/oracle.json").write_bytes(b"{}")
            return {}

        with tempfile.TemporaryDirectory() as work, patch.object(replay.fixture, "build", build), \
                patch.object(replay, "analyze", change), self.assertRaisesRegex(ValueError, "changed"):
            replay.replay(Path(work), [Path("tool")], "plain", 5, 1)


if __name__ == "__main__":
    unittest.main()
