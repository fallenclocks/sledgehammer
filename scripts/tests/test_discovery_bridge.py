"""Portable contract tests. Real OCR is exercised by scripts/discovery/benchmark.py."""
from copy import deepcopy
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "discovery"))
import bridge
import evidence
from benchmark import ACTIONS, Game, challenged_guesses, choose, shape_guesses, signatures


def toy_rounds(seed, variant, names, probes=(3, 0, 0)):
    """Use the simulator's shuffled rules, anonymous labels and arbitrary units."""
    game = Game(seed, variant)
    rounds = []
    for start in (1, 2, 3):
        samples = {}
        for action in ACTIONS:
            if start == 3 and action == "D":
                continue
            for i, label in enumerate(names):
                delta = game.moves[action][i] + (probes[i] if start == 3 and action == "A" else 0)
                samples[action, label] = [delta * (1 + 7 * variant)] * 3
        checks = evidence.verify(rounds[0]["predictions"], samples) if rounds else []
        rounds.append(dict(schema="sledgehammer.hud-evidence/1", build=game.build, start=start,
                           predictions=evidence.predict(samples), checks=checks))
    return rounds


class TransferTest(unittest.TestCase):
    def test_paired_probe_preserves_the_negative_baseline_across_seeds_units_and_names(self):
        for seed in range(30):
            left = toy_rounds(seed, 0, ["z", "y", "x"])
            right = toy_rounds(seed+1, 1, ["s", "u", "t"])
            for row in right:
                row["predictions"].reverse()
                row["checks"].reverse()
            guesses = shape_guesses(*(signatures(r[0]["predictions"]) for r in (left, right)))
            self.assertEqual(guesses, {"z": "s", "y": "t", "x": "u"})
            self.assertEqual(challenged_guesses(guesses, [left, right]), {"z": "s"})

    def test_probe_is_never_used_to_invent_a_match_or_force_the_remaining_pair(self):
        left = toy_rounds(12, 0, ["a", "b", "c"])
        guesses = {"a": "q", "b": "p", "c": "r"}
        for effect in ((0, 0, 0), (3, 0, 2), (-3, 0, 0), (0, 3, 0)):
            right = toy_rounds(23, 1, ["q", "r", "p"], effect)
            self.assertFalse(challenged_guesses(guesses, [left, right]))
        right = toy_rounds(23, 1, ["q", "r", "p"])
        self.assertEqual(challenged_guesses(guesses, [left, right]), {"a": "q"})
        self.assertFalse(challenged_guesses({}, [left, right]))
        self.assertFalse(challenged_guesses(dict(guesses, c="q"), [left, right]))
        for change in (lambda r: r[1].update(start=1),
                       lambda r: r[2].update(build=left[0]["build"]),
                       lambda r: r[1]["checks"][1].update(status="contradicted"),
                       lambda r: r[2]["checks"][0].update(observations=1),
                       lambda r: r[2]["checks"][-1].update(observations=1),
                       lambda r: r[2]["predictions"].pop(),
                       lambda r: r[2]["predictions"][0].update(delta="NaN"),
                       lambda r: r[1]["predictions"].append(r[1]["predictions"][0]),
                       lambda r: r[2]["predictions"][4].update(delta="invalid")):
            edited = deepcopy(right)
            change(edited)
            self.assertFalse(challenged_guesses(guesses, [left, edited]))

    def test_matching_perturbation_can_be_on_a_different_channel(self):
        left = toy_rounds(5, 0, ["i", "j", "k"], (0, -6, 0))
        right = toy_rounds(10, 1, ["m", "o", "n"], (0, 0, -10))
        self.assertEqual(challenged_guesses({"i": "m", "j": "n"}, [left, right]), {"j": "n"})


class PlayerTest(unittest.TestCase):
    def test_transfer_ignores_button_names_and_units(self):
        def readings(actions, scale):
            return [dict(action=a, id="hud.test", delta=str(d * scale))
                    for a, d in zip(actions, [0, 2, -1, 0])]
        left = readings("ABCD", 1)
        self.assertEqual(signatures(left), signatures(readings("DCBA", 100)))
        self.assertEqual(signatures(left[:-1]), {})

    @unittest.skipUnless(sys.platform == "win32", "Windows player smoke test")
    def test_hidden_toy_window(self):
        import player
        tk = player.tk
        root = tk.Tk()
        root.withdraw()

        def act():
            for group in root.winfo_children():
                for button in group.winfo_children():
                    for _ in range(4):
                        button.invoke()

        root.after(0, act)
        root.after(3000, root.destroy)
        with patch.object(tk, "Tk", return_value=root):
            result = player.play(Game(1, 0), 1, "test")
        self.assertEqual("".join(result), "AAABBBCCCDDD")


class BridgeTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.folder = Path(tmp.name)
        self.session = dict(schema="sledgehammer.play/1", build="a", start=2, ms=99, memory_ms=99)
        bridge.write(self.folder / "session.json", self.session)
        self.frame = dict(type="frame", game_window=True, file="one.jpg", session="play",
                          written_ms=51, captured_ms=40)
        (self.folder / "one.jpg").write_bytes(b"\xff\xd8\xff")
        self.visual(self.frame)

    def visual(self, *records):
        (self.folder / "visual.jsonl").write_text("\n".join(map(json.dumps, records)), encoding="utf-8")

    def observe(self, *lines):
        with patch.object(bridge, "invoke", return_value=lines):
            return bridge.observe(self.folder, self.session, ["reader"])

    def test_capture_clock_and_all_readings(self):
        self.visual({"type": "gap"}, self.frame)
        notes = self.observe('{"hud.gold":"41.25","hud.life":"32"}')
        self.assertEqual(notes, [dict(t_ms=40, id="hud.gold", shows="41.25"),
                                 dict(t_ms=40, id="hud.life", shows="32")])

    def test_untrusted_frame_rejected_before_observation(self):
        for change in [dict(file="../one.jpg"), dict(file="C:one.jpg"), dict(game_window=False),
                       dict(captured_ms=-1), dict(captured_ms=100), dict(captured_ms=True)]:
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.visual(dict(self.frame, **change))
                self.observe('{"hud.gold":"1"}')

    def test_mixed_and_duplicate_frames(self):
        for second in [self.frame, dict(self.frame, session="other", captured_ms=70)]:
            self.visual(self.frame, second)
            with self.assertRaises(ValueError):
                self.observe("{}", "{}")

    def test_ambiguous_or_invalid_model_reply(self):
        for lines in [[], ["{}"], ["{}", "{}"], ['{"hud.gold":"1","hud.gold":"2"}'],
                      ['{"hud.gold":"NaN"}'], ['{"hud.gold":2}'], ['{"action":"123"}'],
                      ['{"hud.gold":"1","t_ms":42}']]:
            with self.subTest(lines=lines), self.assertRaises(ValueError):
                self.observe(*lines)

    def test_same_start_and_other_build_rejected(self):
        for index, (build, start) in enumerate([("a", 2), ("b", 1), ("a", 0)]):
            earlier = self.folder / str(index)
            bridge.write(earlier, dict(schema="sledgehammer.learned/1", build=build, start=start))
            with self.assertRaisesRegex(ValueError, "different start"):
                bridge.analyze(self.folder, Path(sys.executable), [], earlier)

    def test_existing_work_is_preserved(self):
        path = self.folder / "moments.md"
        path.write_text("keep", encoding="utf-8")
        with self.assertRaises(FileExistsError):
            bridge.analyze(self.folder, Path(sys.executable), [])
        self.assertEqual(path.read_text(encoding="utf-8"), "keep")

    def test_changed_earlier_results(self):
        path = self.folder / "learned.json"
        bridge.write(path, {})
        (self.folder / "discovery").mkdir()
        bridge.write(self.folder / "discovery/evidence.json",
                     dict(schema="sledgehammer.hud-evidence/1", learned_sha256="mismatch"))
        with self.assertRaisesRegex(ValueError, "prior predictions"):
            bridge.previous(path, {})

    def test_inspect_existing_pictures_first(self):
        v = dict(places=2, spots=[{}, {}], held=False, look_at=[65], wrong=[44], sure=1.0)
        def request():
            return bridge.plan({"build": "a", "start": 1, "values": {"hud.life": v}})["questions"][0]
        self.assertEqual(request()["request"], "review_reading")
        v.pop("wrong")
        self.assertEqual(request()["request"], "inspect_frame")
        v.pop("look_at")
        self.assertEqual(request()["request"], "vary_one_value")
        self.assertEqual(request()["sure"], 1.0)
        hypotheses = [dict(id="hud.life", action=a, delta="1") for a in "BC"]
        hypotheses.append(dict(id="hud.gold", action="B", delta="2"))
        self.assertEqual(choose(hypotheses, [request()])[0], "C")

    def test_analyst_sees_only_questions_and_checks(self):
        packet = dict(questions=[{"id": "hud.gold"}], build="private", start=1)
        with patch.object(bridge, "invoke", return_value=["[]"]) as run:
            self.assertEqual(bridge.select(packet, [], ["planner"]), [])
            self.assertEqual(set(run.call_args.args[1]), {"schema", "questions", "checks"})
        for bad in ["[0,0]", "[true]", "[1]", '["click"]', '{"execute":"action"}']:
            with patch.object(bridge, "invoke", return_value=[bad]), self.assertRaises(ValueError):
                bridge.select(packet, [], ["planner"])

    def test_python_observer_protocol(self):
        reader = self.folder / "reader.py"
        reader.write_text("import json, sys\nassert json.load(sys.stdin) == ['/9j/']\n"
                          "print(json.dumps({'hud.gold':'77'}))\n", encoding="utf-8")
        notes = bridge.observe(self.folder, self.session, [sys.executable, reader])
        self.assertEqual(notes, [dict(t_ms=40, id="hud.gold", shows="77")])


class EvidenceTest(unittest.TestCase):
    def setUp(self):
        self.notes = [dict(id="hud.gold", t_ms=i, shows=n) for i, n in enumerate(["1.20", "1.10", "1.00"])]
        self.trials = [dict(action="buy", before_ms=i, after_ms=i+1) for i in range(2)]

    def test_controls_and_conflicts(self):
        samples = evidence.effects(self.notes, self.trials, 2)
        prediction = evidence.predict(samples)
        self.assertEqual(prediction, [dict(action="buy", id="hud.gold", delta="-0.10")])
        for notes, status in [(self.notes, "reproduced"), (self.notes[:2], "unresolved"),
                              ([], "unresolved"), (self.notes[::-1][:1] + self.notes[:1], "unresolved"),
                              (self.notes[:2] + [dict(self.notes[2], shows="1.10")], "contradicted")]:
            fresh = evidence.effects(notes, self.trials, 2)
            self.assertEqual(evidence.verify(prediction, fresh)[0]["status"], status)
            if status != "reproduced":
                self.assertFalse(evidence.predict(fresh))

    def test_repeated_or_overlapping_trial_rejected(self):
        with self.assertRaises(ValueError):
            evidence.effects(self.notes, self.trials * 2, 2)
