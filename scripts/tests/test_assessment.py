"""Use generated, distinct cases to exercise both scoring and refusal paths."""
from copy import deepcopy
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "discovery"))
import assessment
from bridge import write
from ledger import document


class IndependentScoringTest(unittest.TestCase):
    def setUp(self):
        self.reference = dict(schema="sledgehammer.trial-reference/1", exposure="synthetic",
                              build="a" * 64, wanted_sha256="b" * 64, nonce="c" * 64, cases={
                                  "a": dict(target="player.gold", expected=10, profile="partial"),
                                  "b": dict(target="game.save_game", expected=None, profile="anonymous"),
                                  "c": dict(target="character.health", expected=None, profile="named"),
                                  "d": dict(target="game.world_loaded", expected=35, profile="anonymous")})
        self.plan = assessment.freeze(self.reference)
        self.observed = dict(schema="sledgehammer.trial-observations/1",
                             plan_sha256=assessment.stamp(self.plan), build="a" * 64, wanted_sha256="b" * 64,
                             manual_actions=3, choices=dict(a=10, b=23, c=None, d=None))
        self.submission = assessment.submit(self.plan, self.observed)
        self.receipt = assessment.stamp(self.submission)

    def test_public_plan_hides_answers_and_abstentions(self):
        self.assertNotIn("expected", json.dumps(self.plan))
        self.assertNotIn("nonce", self.plan)
        self.assertEqual(self.plan["cases"]["b"], dict(target="game.save_game", profile="anonymous"))
        reordered = dict(self.reference, cases=dict(reversed(list(self.reference["cases"].items()))))
        self.assertEqual(assessment.freeze(reordered), self.plan)

    def test_all_four_outcomes_and_no_self_approval(self):
        result = assessment.score(self.plan, self.submission, self.reference, self.receipt)
        self.assertEqual(result["counts"], dict(correct=1, wrong=1, missed=1, withheld=1))
        self.assertEqual(result["manual_actions"], 3)
        self.assertEqual(result["errors"], {"b": "wrong", "d": "missed"})
        self.assertEqual(result["profiles"]["anonymous"], {"wrong": 1, "missed": 1})
        self.assertFalse(result["independence_verified"] or result["release_allowed"])
        changed = dict(self.observed, choices=dict(self.observed["choices"], a=11))
        submission = assessment.submit(self.plan, changed)
        judge = assessment.score(self.plan, submission, self.reference, assessment.stamp(submission))
        self.assertEqual(judge["counts"]["wrong"], 2)

    def test_a_prediction_cannot_disappear_change_build_or_use_a_boolean(self):
        for changes in (dict(choices={"a": 10}), dict(choices=dict(self.observed["choices"], unknown=None)),
                        dict(plan_sha256="d" * 64), dict(build="e" * 64), dict(wanted_sha256="f" * 64),
                        dict(manual_actions=-1), dict(manual_actions=False), dict(extra="unexpected")):
            with self.assertRaises(ValueError):
                assessment.submit(self.plan, dict(self.observed, **changes))
        for value in (True, 1.5, "10", -1, 2**64):
            with self.assertRaises(ValueError):
                assessment.submit(self.plan, dict(self.observed, choices=dict(self.observed["choices"], b=value)))

    def test_rejects_changed_plans_references_and_predictions(self):
        corrected = deepcopy(self.submission)
        corrected["choices"]["b"] = None
        corrected_ref = deepcopy(self.reference)
        corrected_ref["cases"]["b"]["expected"] = 23
        changed_plan = dict(self.plan, exposure="unseen_reported")
        for plan, submission, reference, receipt in (
                (changed_plan, self.submission, self.reference, self.receipt),
                (self.plan, self.submission, corrected_ref, self.receipt),
                (self.plan, corrected, self.reference, self.receipt),
                (self.plan, corrected, self.reference, assessment.stamp(corrected))):
            with self.assertRaises(ValueError):
                assessment.score(plan, submission, reference, receipt)

    def test_one_different_pointer_or_type_is_an_incorrect_location(self):
        field = dict(root=0x1020, steps=[40], offset=12, type="i32")
        self.reference["cases"]["a"]["expected"] = field
        plan = assessment.freeze(self.reference)
        for guess in (field, dict(field, steps=[]), dict(field, root=0x1030),
                      dict(field, offset=16), dict(field, type="f32")):
            observed = dict(self.observed, plan_sha256=assessment.stamp(plan),
                            choices=dict(self.observed["choices"], a=guess))
            sent = assessment.submit(plan, observed)
            report = assessment.score(plan, sent, self.reference, assessment.stamp(sent))
            self.assertEqual("a" in report["errors"], guess != field)
        self.assertFalse(assessment.location(dict(field, steps=[False])))
        self.assertFalse(assessment.location(dict(field, steps=[-1])))
        self.assertFalse(assessment.location(dict(field, type="ptr")))

    def test_separate_cli_steps_never_require_the_reference_for_submission(self):
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch)
            write(root / "ref.json", self.reference)
            write(root / "observed.json", self.observed)

            def step(*options):
                result = subprocess.run([sys.executable, assessment.__file__, *options],
                                        cwd=root, capture_output=True, check=True, timeout=20)
                return json.loads(result.stdout)

            frozen = step("freeze", "--reference", "ref.json", "--out", "plan.json")
            self.assertEqual(frozen["sha256"], self.observed["plan_sha256"])
            (root / "ref.json").rename(root / "retained.json")
            sent = step("submit", "--plan", "plan.json", "--observed", "observed.json",
                        "--out", "submission.json")
            self.assertEqual(sent["sha256"], self.receipt)
            result = step("score", "--plan", "plan.json", "--reference", "retained.json",
                          "--submission", "submission.json", "--receipt", sent["sha256"], "--out", "score.json")
            self.assertEqual(result["counts"]["correct"], 1)
            self.assertEqual(document(root / "score.json")["manual_actions"], 3)


if __name__ == "__main__":
    unittest.main()
