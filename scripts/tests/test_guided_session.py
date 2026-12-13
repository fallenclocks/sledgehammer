"""Exercise the guide against an artificial stream of recorder summaries."""
from collections import Counter
import hashlib
from pathlib import Path
import tempfile
import types
import unittest

from scripts.guided.session import Guide, verify_recording


class GuideTest(unittest.TestCase):
    def setUp(self):
        self.cfg = dict(actions={str(i): f"action {i}" for i in range(8)}, repetitions=6,
                        criteria=dict(before_ms=1000, after_ms=2500), build="a" * 64)
        self.guide = Guide(self.cfg, 17)

    def tick(self, now, marks=(), **kwargs):
        frame = dict(ready=True, leaf=True, focused=True, safe_since=0, clock=now,
                     markers=list(marks))
        frame.update(kwargs)
        return self.guide.tick(frame)

    def test_confirmation_required_and_balanced_schedule(self):
        self.assertIsNone(self.tick(800, [750], leaf=False))
        self.tick(1000, [950])
        scheduled = self.guide.pending.copy()
        self.assertNotEqual(scheduled, Guide(self.cfg, 18).pending)
        for n in range(48):
            t = 4000 + n * 9000
            self.assertEqual(self.tick(t, [t - 50]), "GO")
            self.assertIsNone(self.tick(t + 400, [t + 350]))
            self.assertEqual(self.tick(t + 2800), "Confirm.")
            self.tick(t + 4000, [t + 3950])
        self.assertEqual(self.guide.phase, "done")
        self.assertEqual([x["action"] for x in self.guide.trials], scheduled)
        self.assertEqual(Counter(scheduled), {k: 6 for k in self.cfg["actions"]})
        self.assertEqual(self.guide.trials[0]["t_ms"], 3950)
        self.assertEqual(self.guide.trials[0]["confirm_ms"], 7950)

    def test_interruptions_and_unconfirmed_outcomes(self):
        self.tick(1000, [950])
        self.tick(5000, [4950])
        self.tick(6000, safe_since=5980, focused=False)
        self.assertEqual(self.guide.phase, "ready")
        self.tick(11000, [10950])
        self.tick(14000)
        self.tick(23500)
        self.assertEqual(len(self.guide.pending), 47)
        self.assertEqual(len(self.guide.rejected), 2)
        self.assertFalse(self.guide.trials)
        self.tick(26500, [25600])
        self.assertEqual(self.guide.phase, "ready")
        self.tick(30000, [29900, 29950])
        self.assertEqual(self.guide.phase, "ready")

    def test_saved_prefix_and_markers_are_checked(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            folder = root / "one/record"
            folder.mkdir(parents=True)
            path = folder / "one.shtrace"
            path.write_bytes(b"sample and tail")
            reader = types.SimpleNamespace(offset=6, digest=hashlib.sha256(b"sample"),
                                           marks=[4000, 8000], frame={"window_ms":100})
            self.guide.trials.append(dict(action="1", t_ms=4000, confirm_ms=8000))
            def verify():
                return verify_recording(root, reader, self.guide, self.cfg)
            self.assertEqual(verify()["digest"], hashlib.sha256(path.read_bytes()).hexdigest())
            reader.marks.pop()
            with self.assertRaisesRegex(RuntimeError, "confirmed"):
                verify()
            path.write_bytes(b"replacement")
            with self.assertRaisesRegex(RuntimeError, "differs"):
                verify()
