"""Blinded, entirely local records and independently labelled outcome windows."""
import copy
import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "discovery"))
from bridge import read
from lifecycle import COHORTS, PROTOCOL, compare_events, labels
from reconstruction import inventory


def report(build="a"):
    item = dict(name="#123", fields=[dict(name=name, offset=i*4, size=4)
                for i, name in enumerate(("Gold", "Wallet", "Price", "ItemCost", "#unknown"))],
                functions=[dict(name="", returns=dict(exact=True, offset=4, len=4)),
                           dict(name="Amount", returns=dict(exact=True, offset=16, len=4))])
    return dict(schema="sledgehammer.frozen-types/1", build=build, types=[item],
                places=[{"of": None}], functions=[{"name": ""}],
                values=[{"name": "State", "values": [["Ready", 0]]}])


class InventoryTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name)

    def rows(self, kind):
        return [json.loads(row) for row in (self.home / f"{kind}.jsonl").read_text().splitlines()]

    def test_duplicate_reports_rivals_and_gaps(self):
        source = report()
        before = copy.deepcopy(source)
        result = inventory(self.home, {"program": source, "idle": dict(reversed(list(source.items())))},
                           gaps={"menu": "withheld", "data": "unsupported"})
        rows = self.rows("records")
        self.assertEqual(source, before)
        self.assertEqual(len(rows), 12)
        self.assertEqual(result["records"], len(rows))
        self.assertEqual(sum(result["disposition"].values()), 12)
        self.assertEqual(result["stages"]["idle"]["status"], "duplicate")
        self.assertEqual(result["stages"]["menu"]["status"], "withheld")
        self.assertIsNone(result["stages"]["data"]["observed"])
        self.assertIsNone(result["possible_records"])
        self.assertEqual(result["verified_roles"], 0)
        aliases = {a["proposal"]: a for a in self.rows("aliases")}
        self.assertEqual(set(aliases), {"balance", "price", "field_reader", "returned_member"})
        ids = {row["id"] for row in rows}
        for key, row in aliases.items():
            self.assertEqual(row["status"], "hypothesis")
            self.assertTrue(row["opposing"] or "no_counterexample_observed" in row["gaps"])
            self.assertTrue(set(row["opposing"] + row["support"]) <= ids)
            self.assertTrue(row["falsifier"])
            if key in ("balance", "price"):
                self.assertEqual(len(row["opposing"]), 2)

    def test_uncertain_location_is_not_a_contradiction(self):
        source = report()
        fields = source["types"][0]["fields"]
        fields[1].update(grade="lead", doubt="unconfirmed")
        fields[3]["offset"] = fields[2]["offset"]
        out = inventory(self.home, {"data": source})
        self.assertEqual(out["stages"]["data"]["uncertain_locations"], 1)
        self.assertEqual(out["disposition"]["conflicting"], 2)
        self.assertNotIn("field_reader", [a["proposal"] for a in self.rows("aliases")])

    def test_wrong_build(self):
        with self.assertRaisesRegex(ValueError, "mix builds"):
            inventory(self.home, {"program": report(), "idle": report("b")})
        self.assertFalse((self.home / "records.jsonl").exists())


class OutcomeTest(unittest.TestCase):
    def setUp(self):
        spec = read(PROTOCOL)
        self.rule = spec["roles"][0]
        self.criteria = spec["criteria"]
        self.markers, self.events = [], []
        for launch in range(5):
            t = 1000
            for key in COHORTS:
                for action in self.rule[key]:
                    self.markers.append(dict(launch=launch, trace=f"trace-{launch}", t_ms=t,
                                             outcome=action, durable=action == "manual_commit"))
                    if action == "manual_commit":
                        self.events.append(dict(launch=launch, t_ms=t+100, function=11))
                    t += 700

    def score(self):
        return compare_events(self.events, self.markers, self.rule, 11, self.criteria)

    def test_failed_save_duplicate_and_miss(self):
        self.assertTrue(self.score()["supported"])
        bad = next(r for r in self.markers if r["outcome"] == "failed_save")
        self.events.append(dict(launch=bad["launch"], function=11, t_ms=bad["t_ms"]))
        self.assertEqual(self.score()["counts"]["false"], 1)
        self.events[-1] = self.events[0]
        self.assertEqual(self.score()["counts"]["duplicates"], 1)
        self.events = self.events[1:-1]
        self.assertEqual(self.score()["counts"]["missed"], 1)
        self.assertFalse(self.score()["supported"])

    def test_conflicting_incomplete_or_overlapping(self):
        with self.assertRaises(ValueError):
            labels(self.markers + [self.markers[0]], self.rule)
        self.markers[-1]["durable"] = True
        with self.assertRaises(ValueError):
            self.score()
        self.markers.pop()
        self.assertIn("matched_launches", self.score()["missing_cohorts"])
        self.markers[-1]["t_ms"] = self.markers[-2]["t_ms"] + 1
        with self.assertRaises(ValueError):
            self.score()

    def test_world_without_prior_load_is_not_ready(self):
        self.rule = read(PROTOCOL)["roles"][2]
        self.criteria["min_per_role"] = 1
        self.markers.clear()
        self.events.clear()
        for key in COHORTS:
            for action in self.rule[key]:
                t = 1000 * (1 + len(self.markers))
                self.markers.append(dict(launch=1, trace="one", outcome=action, t_ms=t,
                                         usable=key == "positive", restored_before=True))
                if key == "positive":
                    self.events.append(dict(launch=1, t_ms=t, function=11))
        for m in self.markers:
            m["state_returned"] = False
        self.assertEqual(self.score()["counts"]["ordering"], 1)
        self.assertFalse(self.score()["supported"])


if __name__ == "__main__":
    unittest.main()
