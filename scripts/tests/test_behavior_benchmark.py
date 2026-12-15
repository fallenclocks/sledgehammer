"""Compile both synthetic applications and exercise the private evaluation."""

import importlib.util
import os
import tempfile
import unittest
from pathlib import Path


SCRIPT = Path(__file__).resolve().parents[1] / "benchmark" / "behavior.py"
spec = importlib.util.spec_from_file_location("behavior", SCRIPT)
bench = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bench)


class Benchmark(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        cls.root = Path(temp.name).resolve() / "experiment"
        bench.prepare(cls.root)
        cls.blind = cls.root / "blind"
        cls.private = cls.root / "private"
        cls.key = bench.load(cls.private / "oracle.json")

    def setUp(self):
        self.path = self.root / "response.json"
        self.response = bench.load(self.blind / "predictions.json")

    def score(self):
        bench.save(self.path, self.response)
        return bench.score(self.root, self.path)

    def test_blinding_and_independent_recordings(self):
        self.assertEqual({p.name for p in self.blind.iterdir()},
                         {"evidence.json", "predictions.json"})
        builds = bench.load(self.blind / "evidence.json")["builds"]
        self.assertNotEqual(builds["v1"]["exe_sha256"], builds["v2"]["exe_sha256"])
        self.assertTrue(set(builds["v1"]["functions"]).isdisjoint(builds["v2"]["functions"]))
        for version, build in builds.items():
            folder = self.private / version
            self.assertEqual(set(build), {"exe_sha256", "functions", "trials"})
            self.assertEqual(build["exe_sha256"], bench.digest(folder / bench.EXE))
            self.assertEqual(len(build["trials"]), 30)
            for trial in build["trials"]:
                self.assertEqual(set(trial), {"before", "after", "amount", "windows"})
                for hits in trial["windows"]:
                    self.assertEqual(hits, sorted(hits))
                    self.assertTrue(set(hits) <= set(build["functions"]))
            train = bench.digest(folder / "train/train.shtrace")
            self.assertNotEqual(train, bench.digest(folder / "test/test.shtrace"))
            plan = bench.load(folder / "deposit.json")
            self.assertNotIn("test", plan)
            self.assertEqual(plan["train"], [train])
            self.assertEqual({l["trace"] for l in plan["labels"]}, {train})

    def test_solve_from_blind_state_changes_alone(self):
        packet = bench.load(self.blind / "evidence.json")
        for version, build in packet["builds"].items():
            for action, delta in packet["operations"].items():
                possible = set(build["functions"])
                for row in build["trials"]:
                    change = [a - b for a, b in zip(row["after"], row["before"])]
                    observed = set(row["windows"][1])
                    if change == [n * row["amount"] for n in delta]:
                        possible &= observed
                    else:
                        possible -= observed
                token, = possible
                self.response["answers"][f"{version}.{action}"] = token
        result = self.score()
        self.assertEqual(result["result"]["correct"], 8)
        self.assertLessEqual(result["blind_baseline"]["correct"], 2)

    def test_wrong_and_abstained(self):
        self.assertIsNone(self.score()["result"]["precision"])
        answers = self.response["answers"]
        answers["v1.deposit"] = self.key["answers"]["v1.deposit"]
        answers["v2.reserve"] = self.key["answers"]["v2.release"]
        result = self.score()
        self.assertEqual(result["result"], dict(total=8, correct=1, wrong=1,
                                                abstained=6, coverage=0.25,
                                                accuracy=0.125, precision=0.5))
        self.assertEqual(result["by_build"]["v2"]["wrong"], 1)

    def test_bad_predictions(self):
        answers = self.response["answers"]
        answers["v1.deposit"] = self.key["answers"]["v2.deposit"]
        with self.assertRaisesRegex(ValueError, "unknown function"):
            self.score()
        del answers["v1.deposit"]
        with self.assertRaisesRegex(ValueError, "every question"):
            self.score()
        self.response["evidence_sha256"] = "0" * 64
        with self.assertRaisesRegex(ValueError, "stale"):
            self.score()
        self.path.write_text('{"answers": {}, "answers": {}}')
        with self.assertRaisesRegex(ValueError, "duplicate"):
            bench.score(self.root, self.path)
        self.path.write_bytes(b" " * 16385)
        with self.assertRaisesRegex(ValueError, "16 KiB"):
            bench.score(self.root, self.path)

    def test_tampering_detected(self):
        for path in (self.blind / "evidence.json", self.private / "v2/test/test.shtrace",
                     self.private / "oracle.json", self.private / "v1/tokens.json"):
            data = path.read_bytes()
            try:
                path.write_bytes(data + b" ")
                with self.assertRaisesRegex(ValueError, "changed"):
                    self.score()
            finally:
                path.write_bytes(data)
        with self.assertRaises(FileExistsError):
            bench.prepare(self.root)

    @unittest.skipUnless(os.environ.get("SLEDGEHAMMER_BENCH_TOOL"),
                         "set SLEDGEHAMMER_BENCH_TOOL to a current discover executable")
    def test_cli_pipeline(self):
        result = bench.pipeline(self.root, Path(os.environ["SLEDGEHAMMER_BENCH_TOOL"]).resolve())
        self.assertEqual(result["result"]["correct"], 8)
        self.assertEqual(len(result["comparisons"]), 8)
        self.assertEqual(set(result["comparisons"].values()), {"supported"})
        if os.name == "nt":
            cross = result["cross_build"]
            self.assertEqual(cross["after"]["correct"], len(bench.DELTAS))
            self.assertEqual(cross["bindings"]["wrong"], 0)
            queue = bench.load(self.root / "review-queue.json")
            for row in queue["rows"]:
                if row["reason"] == "ambiguous":
                    self.assertEqual(row["disposition"], "held")
                    self.assertIsNone(row["migrated"])
                    self.assertNotEqual(row["old"]["id"], row["proposed"]["id"])
                    self.assertTrue(row["needed_review"])
                for evidence in row["evidence"].values():
                    self.assertTrue(evidence["candidate"]["positive"])
                    self.assertTrue(evidence["rival"]["controls"])
            with self.assertRaisesRegex(ValueError, "changed review"):
                bench.score_queue(self.root, "0" * 64)
        with self.assertRaises(FileExistsError):
            bench.pipeline(self.root, Path("unused"))


class Migration(unittest.TestCase):
    def setUp(self):
        self.old = dict(build="a", functions=[])
        self.new = dict(build="b", functions=[])
        self.report = dict(old_build="a", new_build="b", matches=[])
        self.comparisons = {}
        self.truth = {}
        for i, action in enumerate(bench.DELTAS, 1):
            held = action in ("reserve", "release")
            self.old["functions"].append(dict(id=i, rva=i, quarantined=False))
            self.new["functions"].append(dict(id=i, rva=0 if held else i+10, quarantined=held))
            match = dict(old_id=i, old_rva=i, reason="ambiguous" if held else "exact_fingerprint")
            if held:
                self.new["functions"].append(dict(id=i+10, rva=i+10, quarantined=False))
            else:
                match["new_rva"] = i+10
            self.report["matches"].append(match)
            for v, build, rva in (("v1", "a", i), ("v2", "b", i+10)):
                self.truth[f"{v}.{action}"] = rva
                self.comparisons[f"{v}.{action}"] = dict(build=build, verdict="supported",
                                                          candidate=dict(rva=rva))

    def queue(self):
        records = bench.join_records(self.old, self.new, self.report, "a", "b")
        return bench.review_queue(records, self.comparisons)

    def test_ambiguous_stays_held(self):
        queue = self.queue()
        counts = bench.measure(queue, self.truth)
        self.assertEqual(counts["before"], dict(correct=2, held=2, wrong=0, unscored=0))
        self.assertEqual(counts["after"]["correct"], 4)
        self.assertEqual(counts["bindings"], counts["before"])
        held = [row for row in queue["rows"] if row["disposition"] == "held"]
        self.assertEqual([r["action"] for r in held], ["release", "reserve"])
        held[0]["disposition"] = "retained"
        with self.assertRaisesRegex(ValueError, "false release"):
            bench.measure(queue, self.truth)

    def test_disagreement_and_wrong_acceptance(self):
        self.new["functions"][0]["rva"] = self.report["matches"][0]["new_rva"] = 99
        self.new["functions"].append(dict(id=99, rva=11, quarantined=False))
        counts = bench.measure(self.queue(), self.truth)
        self.assertEqual(counts["before"]["wrong"], 1)
        self.assertEqual(counts["bindings"]["held"], 3)
        self.comparisons["v2.deposit"]["candidate"]["rva"] = 99
        with self.assertRaisesRegex(ValueError, "wrong"):
            bench.measure(self.queue(), self.truth)

    def test_contrary_result_and_missing_key(self):
        self.comparisons["v1.withdraw"]["verdict"] = "contradicted"
        counts = bench.measure(self.queue(), self.truth)
        self.assertEqual(counts["bindings"]["held"], 3)
        self.assertEqual(counts["after"]["held"], 1)
        del self.truth["v2.reserve"]
        for stage in bench.measure(self.queue(), self.truth).values():
            self.assertEqual(stage["unscored"], 1)

    def test_inconsistent_or_duplicate_migration(self):
        self.new["functions"][2]["quarantined"] = False
        self.new["functions"][2]["rva"] = 99
        with self.assertRaisesRegex(ValueError, "false release"):
            self.queue()
        self.report["matches"].append(self.report["matches"][0])
        with self.assertRaisesRegex(ValueError, "duplicate"):
            self.queue()


if __name__ == "__main__":
    unittest.main()
