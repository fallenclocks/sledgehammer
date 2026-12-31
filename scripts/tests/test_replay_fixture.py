"""Checks for repeatable static scoring. No compiler or game needed."""
import copy
import json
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
    @staticmethod
    def migration():
        def row(uid, rva):
            return {"id": uid, "rva": rva, "quarantined": rva == 0}

        def db(build, revision, limit, rows):
            return {"schema": "sledgehammer.address-db/1", "build": build, "revision": revision,
                    "next_id": limit, "functions": rows, "vtables": [],
                    "counts": {"quarantined_functions": sum(r["quarantined"] for r in rows)}}

        return (db("a", 1, 4, [row(1, 16), row(3, 32)]),
                db("b", 1, 3, [row(1, 64), row(2, 80)]),
                db("b", 2, 5, [row(1, 80), row(3, 0), row(4, 64)]),
                {"old_build": "a", "new_build": "b", "counts": {"matched_total": 1, "new_functions": 2},
                 "matches": [{"old_id": 1, "old_rva": 16, "new_rva": 80, "reason": "exact_registry"},
                             {"old_id": 3, "old_rva": 32, "reason": "ambiguous"}]})

    def test_saved_ids_follow_decisions_and_match_the_fresh_index(self):
        self.assertEqual(replay.check_migration(*self.migration()), {"held": 1, "carried": 1, "new": 1})
        for name, change in (
                ("lost", lambda db: db["functions"].pop(1)),
                ("reused", lambda db: db["functions"][2].update(id=2)),
                ("collision", lambda db: db["vtables"].append(db["functions"][0])),
                ("invalid hold", lambda db: db["functions"][1].update(quarantined=False)),
                ("stale index", lambda db: db["functions"][2].update(rva=88)),
                ("bad count", lambda db: db["counts"].update(quarantined_functions=2)),
                ("rolled back", lambda db: db.update(revision=1))):
            old, fresh, db, report = self.migration()
            change(db)
            with self.subTest(name=name), self.assertRaises(ValueError):
                replay.check_migration(old, fresh, db, report)

    def test_equal_totals_and_addresses_cannot_hide_a_reassigned_id(self):
        old, fresh, db, report = self.migration()
        db["functions"][1]["id"], db["functions"][2]["id"] = 4, 3
        with self.assertRaisesRegex(ValueError, "decision"):
            replay.check_migration(old, fresh, db, report)
        old, fresh, db, report = self.migration()
        report["matches"][1]["new_rva"] = 64
        with self.assertRaisesRegex(ValueError, "decision"):
            replay.check_migration(old, fresh, db, report)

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

    def test_saved_inputs_are_copied_and_checked_before_analysis_without_rebuilding(self):
        with tempfile.TemporaryDirectory() as work, patch.object(replay.fixture, "build", build), \
                patch.object(replay, "analyze", return_value={"files": {}}) as analyze:
            home = Path(work)
            tools = [Path("tool")]
            row = replay.replay(home / "plain", tools, "plain", 0, 1)
            receipt = {"schema": "sledgehammer.static-replay/1", "scope": "synthetic",
                       "release_allowed": False, "seed": 0, "modules": 1, "variants": [row]}
            path = home / "score.json"
            path.write_text(json.dumps(receipt), encoding="utf-8")
            seed, modules, saved = replay.saved_inputs(path)
            self.assertEqual((seed, modules), (0, 1))
            with patch.object(replay.fixture, "generate") as generator, patch.object(replay.fixture, "build") as compiler:
                again = replay.replay(home / "fresh", tools, "plain", seed, modules, saved["plain"])
                generator.assert_not_called()
                compiler.assert_not_called()
            self.assertEqual(row, again)
            self.assertEqual(analyze.call_count, 4)
            for i, name in enumerate(replay.INPUTS):
                source = home / "plain" / name
                pristine = source.read_bytes()
                source.write_bytes(pristine + b"changed")
                with self.subTest(name=name), self.assertRaisesRegex(ValueError, "changed"):
                    replay.replay(home / str(i), tools, "plain", seed, modules, saved["plain"])
                source.write_bytes(pristine)
                self.assertEqual((home / "fresh" / name).read_bytes(), pristine)
            self.assertEqual(analyze.call_count, 4)
            for changed in ({"variants": [row, row]}, {"release_allowed": True}, {"scope": "other"},
                            {"variants": [dict(row, variant="../outside")]}, {"variants": [dict(row, inputs={})]},
                            {"variants": [dict(row, builds={})]}):
                path.write_text(json.dumps({**receipt, **changed}), encoding="utf-8")
                with self.assertRaises(ValueError):
                    replay.saved_inputs(path)


if __name__ == "__main__":
    unittest.main()
