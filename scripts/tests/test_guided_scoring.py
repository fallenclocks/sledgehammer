"""Exercise guided scoring with generated traces and the local discovery CLI."""

import importlib.util
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch


SCRIPTS = Path(__file__).resolve().parents[1]
EXE = "sledgehammer-discover" + (".exe" if os.name == "nt" else "")
TOOL = Path(os.environ.get("SLEDGEHAMMER_BENCH_TOOL", SCRIPTS.parent / "target/release" / EXE))


def load_module(folder, name):
    spec = importlib.util.spec_from_file_location(name, SCRIPTS / folder / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


bench = load_module("benchmark", "behavior")
scoring = load_module("guided", "scoring")


class GuidedScoring(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(dir=SCRIPTS.parent)
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.config = dict(
            actions=dict(a="Open <script>", b="Close", idle="Wait", missing="Missing", c="Read"),
            cases=[dict(action=k, negative="idle", confounder="b") for k in ("a", "missing", "c")],
            criteria=dict(before_ms=100, after_ms=100, min_score=0.5, min_margin=0.2,
                          min_per_role=5))
        self.trace = self.record("train")

    def record(self, split, other_hits=0, reverse=False):
        build = "ab" * 32
        path = self.root / "recordings" / split / "run/record/trials.shtrace"
        path.parent.mkdir(parents=True, exist_ok=True)
        rows, trials = [], []
        for i, act in enumerate(["a", "idle", "b", "c"] * 5):
            hits = [10 if act == "a" else 20 if act == "b" else 30]
            if act == "a" and i // 4 < other_hits:
                hits.append(40)
            if reverse and act == "a":
                hits = [20]
            rows.append(dict(windows=[[101 if split == "train" else 102], hits]))
            trials.append(dict(action=act, t_ms=i * 200 + 100, confirm_ms=i * 200 + 150))
        path.write_bytes(bench.trace(build, rows))
        path.with_name("unrelated.shtrace").write_bytes(bench.trace(build, rows[:2]))
        bench.save(self.root / (split + ".json"),
                   dict(build=build, digest=bench.digest(path), trials=trials))
        return path

    def score(self):
        return scoring.score(self.root, TOOL, self.config).read_text(encoding="utf-8")

    def test_digest_and_identity(self):
        self.trace.write_bytes(self.trace.read_bytes() + b"!")
        with self.assertRaisesRegex(ValueError, "changed train trace"):
            self.score()
        path = self.root / "train.json"
        bench.save(path, dict(bench.load(path), build="cd" * 32, digest=bench.digest(self.trace)))
        with self.assertRaisesRegex(ValueError, "wrong train trace"):
            self.score()

    def test_no_selection_after_recording(self):
        self.record("test")
        with self.assertRaisesRegex(ValueError, "after test"):
            self.score()

    @unittest.skipUnless(TOOL.is_file(), "requires discover CLI")
    def test_partial_results_and_fresh_test(self):
        page = self.score()
        self.assertIn("Open &lt;script&gt;", page)
        self.assertIn("too few positive", page)
        self.assertIn("no candidates", page)
        lock = self.root / "frozen.json"
        original = lock.read_bytes()
        row = bench.load(lock)["cases"][0]
        self.assertEqual(row["selection"], "confounder_leader")
        self.assertEqual(row["experiment"]["frozen"]["known_traces"], [bench.digest(self.trace)])
        self.record("test")
        self.assertIn("supported", self.score())
        self.assertEqual(original, lock.read_bytes())
        with patch.object(scoring.subprocess, "run", side_effect=AssertionError):
            self.assertIn("supported", self.score())
            self.record("test", reverse=True)
            with self.assertRaisesRegex(ValueError, "changed test"):
                self.score()
            lock.write_bytes(original + b" ")
            with self.assertRaisesRegex(ValueError, "changed frozen"):
                self.score()

    @unittest.skipUnless(TOOL.is_file(), "requires discover CLI")
    def test_no_weak_rival_substitution(self):
        self.record("train", other_hits=5)
        self.assertIn("tied leaders", self.score())
        self.record("test", other_hits=1)
        self.assertIn("rejected", self.score())

    @unittest.skipUnless(TOOL.is_file(), "requires discover CLI")
    def test_below_cutoff_rival_and_design_change(self):
        self.record("train", other_hits=2)
        self.assertIn("below threshold runner up", self.score())
        self.config["criteria"]["min_score"] = 0.3
        with self.assertRaisesRegex(ValueError, "changed training"):
            self.score()

    @unittest.skipUnless(TOOL.is_file(), "requires discover CLI")
    def test_missing_test_controls(self):
        self.score()
        self.record("test")
        path = self.root / "test.json"
        session = bench.load(path)
        session["trials"] = [t for t in session["trials"] if t["action"] == "a"]
        bench.save(path, session)
        page = self.score()
        self.assertIn("score unavailable", page)
        self.assertIn("test: too few matched negative", page)

    @unittest.skipUnless(TOOL.is_file(), "requires discover CLI")
    def test_missing_distinct_rival(self):
        path = self.root / "train.json"
        session = bench.load(path)
        rows = [dict(windows=[[101], [10] if t["action"] == "a" else [30]])
                for t in session["trials"]]
        self.trace.write_bytes(bench.trace(session["build"], rows))
        bench.save(path, dict(session, digest=bench.digest(self.trace)))
        self.assertIn("no distinct rival", self.score())
        self.record("test")
        self.assertIn("0 of 3 cases", self.score())


if __name__ == "__main__":
    unittest.main()
