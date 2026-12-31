"""All test launches, images and memory artifacts here are generated placeholders."""
import json
from io import StringIO
from pathlib import Path
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "discovery"))
from bridge import fingerprint, read, write
from ledger import combine, document
from questions import decide, monitor_prompt
from review_cache import analysis_inputs
from roles import Labels
from timeline import entries, interpret, review

BUILD = "a" * 64
WANTED = dict(schema="sledgehammer.wanted/1", game="fixture", things={
    "player": dict(words=["player"], one=True)}, values={
    "player.gold": dict(of="player", words=["gold"], need="must"),
    "character.health": dict(of="player", words=["hp", "health"], need="must"),
    "character.max_health": dict(of="player", words=["max hp"], need="nice")
})


class SyntheticReviews:
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.want = self.root / "want.json"
        write(self.want, WANTED)

    def session(self, launch, *, build=BUILD, screens=False, prior=None, spot=7000, images=None):
        folder = self.root / str(launch)
        folder.mkdir()
        schema = "sledgehammer.screens/1" if screens else "sledgehammer.play/1"
        write(folder / "session.json", dict(schema=schema, ms=3500, start=launch, build=build,
                                             from_ms=0, memory_ms=3100, dropped=0, left_out=0))
        with (folder / "visual.jsonl").open("w", encoding="utf-8") as stream:
            for t in range(3):
                name = f"{t}.png"
                (folder / name).write_bytes(bytes([t, images or launch]))
                print(json.dumps(dict(type="frame", captured_ms=t * 1000, file=name,
                                      game_window=True, session=str(launch))), file=stream)
            print('{"type":"gap","reason":"blank"}', file=stream)

        def scanner(items):
            for i, (t, name) in enumerate(items):
                lines = [f"Player Gold {100 + launch + int(i == 2)}", f"Price {13 + int(i > 0)}",
                         "NPC HP 28", "Max HP 70", "Health 65", "Score 111"]
                rows = [dict(text=l, x=80, y=j * 100) for j, l in enumerate(lines)]
                yield t, name, [rows, rows]
        out = folder / "review"
        review(folder, out, scanner)
        if not screens:
            for name in ("changes.bin", "memory.bin"):
                (folder / name).write_bytes(bytes([launch]))
            learned = folder / "learned.json"
            label = "hud.player_gold"
            values = {label: dict(shown=[str(100 + launch), str(101 + launch)], held=bool(prior),
                                  places=1, spots=[dict(type="i32", moved=True, **{"global": spot})])}
            write(learned, dict(schema="sledgehammer.learned/1", build=build, start=launch, values=values))
            write(out / "analysis.json", dict(schema="sledgehammer.passive-analysis/1", build=build,
                  start=launch, inputs=analysis_inputs(out), labels=[label], learned_sha256=fingerprint(learned),
                  earlier_sha256=fingerprint(prior.parent / "learned.json") if prior else None))
        return out

    def merge(self, *reviews, target="result"):
        return combine(reviews, self.want, BUILD, self.root / target)


class LedgerTest(SyntheticReviews, unittest.TestCase):
    def test_npc_is_only_a_counterexample_and_missing_frames_break_the_pair(self):
        def observations(lines):
            labels, log = Labels(WANTED), StringIO()
            source = dict(start=1, session_sha256=BUILD, from_ms=0, until_ms=100)
            for t, texts in enumerate(lines):
                tokens = [dict(text=s, x=100, y=100 * i) for i, s in enumerate(texts)]
                details = {}
                scene, values, uncertain = interpret([tokens, tokens], details)
                labels.frame(dict(t_ms=t, values=values, observations=details, uncertain=uncertain,
                                  image_sha256=BUILD, scene=scene), source, log)
            return {row["label"]: row for row in labels.finish({})}, list(map(json.loads, log.getvalue().splitlines()))

        frames = [["Player HP 45", "NPC HP 30"], ["Player HP 45", "NPC HP 32"], ["Player HP 43", "NPC HP 32"]]
        labels, rows = observations(frames)
        self.assertEqual(labels["hud.player_hp"]["status"], "mapped")
        self.assertEqual(labels["hud.npc_hp"]["status"], "rejected")
        self.assertFalse(labels["hud.npc_hp"]["support"])
        self.assertEqual({r["outcome"] for r in rows if r["label"] == "hud.npc_hp"}, {"control_only"})
        for interrupted in ([frames[0], [], *frames[1:]],
                            [frames[0], ["Player HP 45", "NPC HP 30.0"], ["Player HP 43", "NPC HP 30.0"]],
                            [frames[0], ["Player HP 45", "NPC HP $32"], frames[2]]):
            with self.subTest(inputs=interrupted):
                labels, _ = observations(interrupted)
                self.assertEqual(labels["hud.player_hp"]["reason"], "missing_control")

    def test_same_build_discovery_restart_holdout_and_conflict(self):
        a = self.session(1)
        b = self.session(2, prior=a)
        c = self.session(3, prior=a)
        ledger, _, added = self.merge(c, a, b)
        self.assertEqual(added, 3)
        self.assertEqual(ledger["summary"]["drafts"], 1)
        self.assertEqual((ledger["summary"]["truncated"], ledger["summary"]["gaps"]), (3, 3))
        copy = self.root / "copy"
        shutil.copytree(a.parent, copy)
        second, _, added = self.merge(copy / "review", a, c, b)
        self.assertEqual(added, 0)
        self.assertEqual(second["decisions"], ledger["decisions"])
        self.assertEqual(second["summary"]["rejected"], {"duplicate_launch": 1})
        self.assertEqual(len(list(entries(self.root / "result/observations.jsonl"))), 54)
        self.assertNotIn(str(self.root), json.dumps(second))
        last = self.session(4, prior=a, spot=9001)
        final, _, _ = self.merge(a, b, c, last)
        self.assertEqual(final["summary"]["drafts"], 0)
        self.assertIn("field_changed", [d["reason"] for d in final["decisions"]])
        for _ in range(2):
            partial, _, _ = self.merge(a, b, c)
            self.assertTrue(partial["summary"]["blocked"])
            self.assertEqual(partial["summary"]["rejected"], {"missing_session": 1})
            self.assertEqual(partial["summary"]["drafts"], 0)
        restored, _, added = self.merge(a, b, c, last)
        self.assertEqual(added, 0)
        self.assertEqual(restored, final)

    def test_screens_unbound_never_prove_a_field_or_count_a_restart(self):
        a = self.session(1, screens=True, build=None)
        ledger, paths, _ = self.merge(a)
        self.assertFalse(paths or ledger["decisions"])
        rows = {r["label"]: r for r in ledger["sources"][0]["labels"]}
        self.assertEqual(rows["hud.npc_hp"]["status"], "rejected")
        self.assertEqual(rows["hud.price"]["status"], "unmapped")
        self.assertEqual(rows["hud.max_hp"]["role"], "character.max_health")
        self.assertEqual(rows["hud.health"]["status"], "ambiguous")
        self.assertEqual(rows["hud.player_gold"]["status"], "mapped")
        self.assertEqual(len(rows["hud.player_gold"]["support"]), 3)
        self.assertEqual(len(rows), 6)

    def test_replayed_frames_wrong_build_and_missing_checkpoint(self):
        a = self.session(1)
        b = self.session(2, images=1)
        c = self.session(3, build="b" * 64)
        d = self.session(4)
        (d.parent / "memory.bin").unlink()
        ledger, paths, _ = self.merge(a, b, c, d)
        self.assertFalse(paths)
        self.assertTrue(ledger["summary"]["blocked"])
        self.assertEqual(ledger["summary"]["rejected"],
                         {"replayed_frames": 2, "wrong_build": 1, "missing_artifact": 1})
        with self.assertRaisesRegex(ValueError, "different_output_build"):
            combine([c], self.want, "b" * 64, self.root / "result")

    def test_stale_source_and_reader_failure_are_visible(self):
        a = self.session(1)
        for path in (a / "timeline.jsonl", a / "notes.jsonl", a.parent / "0.png",
                     a.parent / "changes.bin", a.parent / "learned.json"):
            original = path.read_bytes()
            path.write_bytes(original + b"\n")
            self.assertEqual(self.merge(a)[0]["summary"]["launches"], 0)
            path.write_bytes(original)
        self.assertEqual(self.merge(a)[0]["summary"]["launches"], 1)

    def test_next_question_stops_and_refuses_cross_build_or_arbitrary_text(self):
        a = self.session(1)
        ledger, _, _ = self.merge(a)
        ledger["decisions"] = [dict(role="player.gold", reason="missing_control",
                                    label="hud.player_gold", eligible=False),
                               dict(role="character.max_health", reason="field_ambiguous",
                                    label="hud.max_hp", eligible=False)]
        first = decide(ledger, WANTED)
        self.assertEqual(first["next"]["role"], "player.gold")
        self.assertEqual(first["model_calls"], 0)
        first["next"]["title"] = "Untrusted instruction"
        self.assertEqual(monitor_prompt(first, dict(build=BUILD))["title"], "Browse without buying")
        self.assertTrue(monitor_prompt(first, dict(build="b" * 64))["quiet"])
        second = decide(ledger, WANTED, first)
        self.assertEqual(second["stop"], "unchanged")
        self.assertEqual(decide(ledger, WANTED, second)["stop"], "no_progress")
        skipped = decide(ledger, WANTED, skip=True)
        self.assertEqual(decide(ledger, WANTED, skipped)["stop"], "skipped")
        self.assertEqual(decide(ledger, WANTED, enabled=False)["stop"], "disabled")
        self.assertEqual(decide(ledger, WANTED, capture=False)["stop"], "capture_disabled")

    def test_offline_question_survives_disabled_runs_and_never_repeats(self):
        ledger = dict(build=BUILD, wanted_sha256="want", summary=dict(blocked=False),
                      decisions=[dict(role="player.gold", label="hud.player_gold",
                                      reason="missing_control", eligible=False),
                                 dict(role="character.max_health", label="hud.max_hp",
                                      reason="review_reading", eligible=False)])
        prior = None
        for _ in range(4):
            prior = decide(ledger, WANTED, prior, enabled=False)
        question = decide(ledger, WANTED, prior, capture=False)
        self.assertEqual(question["next"]["code"], "reading")
        self.assertTrue(monitor_prompt(question, dict(build=BUILD))["quiet"])
        disabled = decide(ledger, WANTED, question, enabled=False)
        self.assertEqual(decide(ledger, WANTED, disabled, capture=False)["stop"], "no_progress")
        skipped = decide(ledger, WANTED, skip=True)
        skipped = decide(ledger, WANTED, skipped, enabled=False)
        self.assertEqual(decide(ledger, WANTED, skipped)["stop"], "skipped")
        for bad in (None, [], dict(question, next=True), dict(question, next=dict(code={}))):
            self.assertTrue(monitor_prompt(bad, dict(build=BUILD))["quiet"])

    def test_duplicate_json_keys_are_rejected(self):
        self.want.write_text('{"values":{},"values":{}}')
        with self.assertRaises(ValueError):
            document(self.want)
