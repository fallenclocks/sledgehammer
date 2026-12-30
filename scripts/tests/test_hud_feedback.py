"""Continuous synthetic experiments must earn completion from the observations."""
import json
from collections import Counter
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "discovery"))
import feedback
from benchmark import Game


class LoopTest(unittest.TestCase):
    def setUp(self):
        self.labels = {"hud.gold", "hud.life", "hud.energy"}
        self.rules = [dict(action=a, id=k, delta="0") for a in "ABCD" for k in self.labels]
        self.questions = [dict(id=k, held=True, places=1, routes=1, request="test_meaning")
                          for k in self.labels]
        self.facts = dict(predictions=self.rules,
                          checks=[dict(p, status="reproduced") for p in self.rules])

    def test_no_completion_with_missing_or_ambiguous_evidence(self):
        def verified():
            return feedback.evaluate(self.facts, self.questions, self.labels)["verified"]
        self.assertTrue(verified())
        self.questions[0]["routes"] = 2
        self.assertFalse(verified())
        self.questions[0]["routes"] = 1
        self.facts["checks"][0]["status"] = "unresolved"
        self.assertFalse(verified())
        self.facts["checks"][0]["status"] = "contradicted"
        self.assertFalse(verified())
        self.facts["checks"][0]["status"] = "reproduced"
        self.rules.pop()
        self.assertFalse(verified())

    def test_disputed_rule_gets_another_trial(self):
        self.facts["checks"][-1]["status"] = "contradicted"
        self.facts["predictions"] = []
        key, _ = feedback.decide(self.facts, [], Counter("D"), self.labels)
        self.assertEqual(key, "D")

    def test_ambiguous_reading_prefers_isolating_button(self):
        for p in self.facts["checks"]:
            if p["action"] == "B" or (p["action"] == "C" and p["id"] == "hud.gold"):
                p["delta"] = "5"
        key, _ = feedback.decide(self.facts, [dict(request="vary_one_value", id="hud.gold")],
                                 Counter(), self.labels)
        self.assertEqual(key, "C")

    def test_stalled_player_cannot_claim_completion(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            game = Game(42, 0)
            def read(path):
                return {"questions": [], "predictions": [], "checks": []}
            with patch.object(feedback, "read", read), patch.object(game, "record", return_value=[]), \
                    patch.object(feedback, "analyze", return_value=({"values": {}}, [])):
                stream = feedback.loop(folder, folder, [game])
                next(stream)
                with self.assertRaises(StopIteration) as done:
                    for _ in range(feedback.MAX_MOVES):
                        stream.send(("A", "window"))
                self.assertFalse(done.exception.value)
                result = json.loads((folder / "score.json").read_text())[0]
                self.assertEqual(result["status"], "stalled")
                self.assertEqual(result["sessions"][0]["moves"], 2 + feedback.MAX_STALE)

    def test_reject_unknown_action(self):
        with tempfile.TemporaryDirectory() as tmp:
            stream = feedback.loop(Path(tmp), Path(tmp), [Game(12, 0)])
            next(stream)
            with self.assertRaises(ValueError):
                stream.send(("AB", "window"))

    @unittest.skipUnless(sys.platform == "win32", "Windows player smoke test")
    def test_window_and_timeout(self):
        import player
        root = player.tk.Tk()
        root.withdraw()
        seen = []

        def stream():
            for i in range(2):
                received = yield dict(variant=0, start=1, move=i+1, readings=["Test 15"],
                                      suggested="D", reason="test", progress="", counts={})
                seen.append(received)
            return True

        def click():
            buttons = [b for widget in root.winfo_children() for b in widget.winfo_children()]
            buttons[1].invoke()
            buttons[2].invoke()  # Disabled while processing the first request.

        root.after(10, click)
        root.after(6000, root.destroy)
        with patch.object(player.tk, "Tk", return_value=root):
            self.assertTrue(player.continuous(stream(), 1))
        self.assertEqual(seen, [("B", "window"), ("D", "timeout")])
