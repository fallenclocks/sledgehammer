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
        for path in (self.blind / "evidence.json", self.private / "v2/test/test.shtrace"):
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


if __name__ == "__main__":
    unittest.main()
