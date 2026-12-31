"""Contracts for the passive recorder. These tests never touch a running game."""
from contextlib import redirect_stderr
from io import StringIO
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "discovery"))
import bridge
import knowledge
import passive
import review_cache
import timeline


def row(text, x=910, y=90):
    return dict(text=text, x=x, y=y)


def both(*texts):
    return [[row(t) for t in texts] for _ in range(2)]


class ReadingTest(unittest.TestCase):
    def test_literals_keep_their_context(self):
        scene, values, unsure = timeline.interpret(both("Buy", "Sell", "Price $3.05", "$ 1,220.36",
                                                         "Rounds 2 / 7", "12:35 PM", "Guard 20%"))
        self.assertEqual(scene, "shop")
        self.assertEqual(values, {"shop.price": "3.05", "shop.currency_top_right": "1220.36",
                                  "shop.rounds_top_right.first": "2", "shop.rounds_top_right.second": "7",
                                  "shop.clock_top_right": "12:35", "shop.guard_percent": "20"})
        self.assertEqual(unsure, [])

    def test_zones_clocks_and_incomplete_readings(self):
        self.assertEqual(timeline.readings(row("12:02 a.m.", 20, 740), "unknown"),
                         {"hud.clock_bottom_left": "00:02"})
        self.assertEqual(timeline.readings(row("7:15 pm"), "unknown"), {"hud.clock_top_right": "19:15"})
        self.assertEqual(timeline.readings(row("$1 ,234. 56"), "shop"), {"shop.currency_top_right": "1234.56"})
        self.assertEqual(timeline.readings(row("Health:20 %"), "unknown"), {"hud.health_percent": "20"})
        self.assertEqual(timeline.readings(row("Health 2 0"), "unknown"), {})
        for invalid in ["12:72", "14:34 pm", "press 5", "01", "$5,21", "Health -", "1,3 / 6", "chapter 2"]:
            with self.subTest(invalid=invalid):
                self.assertEqual(timeline.readings(row(invalid), "unknown"), {})

    def test_keep_conflicts_and_missing_readings_out(self):
        for first, second in [
            (["Gold 3"], ["Gold 4"]), (["Gold 3"], []), (["Gold 3", "Gold 3"], ["Gold 3"]),
            (["Gold 3", "Gold 3"], []), (["Buy", "Sell", "Gold 3"], ["Gold 3"]),
        ]:
            got = timeline.interpret([[row(t) for t in lines] for lines in (first, second)])
            self.assertEqual(got, ("unknown", {}, ["hud.gold"]))
        with self.assertRaises(ValueError):
            timeline.interpret([[]])

    def test_scene_requires_distinct_clues_and_a_clear_winner(self):
        for words, wanted in [(["zoom", "waypoint"], "map"), (["Key Mapping", "Keyboard"], "controls"),
                              (["Tonics", "Discard"], "inventory"), (["Resume", "Story"], "pause"),
                              (["Resume", "Resume"], "unknown"), (["Resume", "Story", "Buy", "Sell"], "unknown")]:
            self.assertEqual(timeline.scene([row(t) for t in words]), wanted)

    def test_one_tied_scale_needs_two_shared_clues_in_place(self):
        tied = [row("index"), row("zoom"), row("Buy", 100), row("Price $81", 200)]
        shop = [row("index"), row("BUY", 101), row("Price $81", 201)]
        for passes in ([tied, shop], [shop, tied], [tied[::-1], shop[::-1]]):
            self.assertEqual(timeline.interpret(passes), ("shop", {"shop.price": "81"}, []))
        for second in (tied, [*shop, row("waypoint")], [row("Sell"), shop[2]],
                       [row("Buy", 190), shop[2]], [row("Buy"), row("Zoom"), row("Index"), shop[2]]):
            with self.subTest(second=second):
                self.assertEqual(timeline.interpret([tied, second]), ("unknown", {}, ["hud.price"]))
        disagreement = [row("Buy", 100), row("Price $18", 200)]
        self.assertEqual(timeline.interpret([tied, disagreement]), ("shop", {}, ["shop.price"]))

    def test_menu_terms_and_repetitions_do_not_establish_an_action(self):
        self.assertEqual(timeline.paired_scene(both("Save Game", "Overwrite")), ("saves", True))
        self.assertEqual(timeline.paired_scene(both("Perks", "Attributes")), ("character", True))
        self.assertEqual(timeline.paired_scene(both("Load", "Game", "Overwrite")), ("unknown", True))
        self.assertEqual(timeline.paired_scene(both("Buy", "BUY", "Buy")), ("unknown", True))
        self.assertEqual(timeline.paired_scene([both("Buy", "Price")[0], both("Zoom", "Index")[0]]),
                         ("unknown", False))

    def test_detached_amount_needs_one_label_and_one_number_at_both_scales(self):
        label = dict(row("Player Gold:", 100), right=260, bottom=124)
        amount = row("$127", 308, 92)
        details = {}
        passes = [[label, amount], [dict(amount, x=312), label]]
        self.assertEqual(timeline.interpret(passes, details), ("unknown", {"hud.player_gold": "127"}, []))
        self.assertEqual(details["hud.player_gold"][0]["amount"], dict(x=308, y=92))
        misplaced = [label, dict(amount, x=400)]
        self.assertEqual(timeline.interpret([passes[0], misplaced])[1:], ({}, ["hud.player_gold"]))
        for bad in ([label, amount, row("12", 353)], [label, dict(label, text="Price"), amount],
                    [label, dict(amount, y=200)], [label, dict(amount, x=421)], [label, row("8 2", 308)],
                    [label, row("1", 308), row("0", 319)], [row("Player Gold", 100), amount],
                    [label, dict(amount, x=415, right=445), row(".05", 448, 92)],
                    [label, dict(amount, x=418), row("0", 425, 92)]):
            with self.subTest(bad=bad):
                self.assertNotIn("hud.player_gold", timeline.interpret([bad, bad])[1])
        inline = [row("Player Gold: $127", 100)]
        self.assertFalse(timeline.interpret([passes[0], inline])[1])

    def test_bad_bounding_box_is_not_reused(self):
        for bad in (dict(right="12"), dict(bottom=-1), dict(right=True), dict(bottom=1040)):
            self.assertFalse(review_cache.valid([[dict(row("Price"), **bad)], []]))

    def test_flag_one_explanation_per_uncertain_reading(self):
        for reason, passes in [
            ("one_scale_only", [[row("Gold 14")], []]),
            ("duplicate_label", [[row("Gold 14"), row("Gold 14")], [row("Gold 14")]]),
            ("different_scenes", [[row("Gold 14"), row("Buy"), row("Sell")], [row("Gold 14")]]),
            ("different_units", [[row("Gold $14")], [row("Gold €14")]]),
            ("different_values", [[row("Gold 14")], [row("Gold 17")]]),
            ("different_positions", [[row("Gold 14")], [row("Gold 14", x=20)]])
        ]:
            issues = {}
            with self.subTest(reason=reason):
                self.assertEqual(timeline.interpret(passes, issues=issues)[1:], ({}, ["hud.gold"]))
                self.assertEqual(issues, {"hud.gold": reason})

    def test_legacy_readability_unknown_and_malformed_issue_cannot_be_published(self):
        coverage = timeline.ReadingCoverage()
        coverage.add({"uncertain": []})
        self.assertIsNone(coverage.summary(1))
        for withheld in ({}, {"hud.gold": "invented reason"}):
            with self.assertRaisesRegex(ValueError, "inconsistent_ocr"):
                coverage.add(dict(uncertain=["hud.gold"], ocr=dict(no_text=False,
                                  digits_on_both=True, withheld=withheld)))

    def test_objective_text_is_a_highlight_without_creating_numeric_evidence(self):
        inputs = [(0, both("Find the camp")), (3000, both("Find the camp")),
                  (5000, [[row("Enter the camp")], [row("Enter the cave")]]),
                  (7000, both("Rest at camp"))]
        def scanner(pictures):
            for t, result in pictures:
                yield t, Path("screen.jpg"), result
        events = [event for _, event in timeline.events(inputs, scanner)]
        self.assertEqual([e["new_text"] for e in events], [["Find the camp"], [], [], ["Rest at camp"]])
        self.assertFalse(any(e["values"] for e in events))
        self.assertEqual(events[1]["reasons"], [])


class PrivateFiles(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()

    def recording(self, screens=False):
        session = dict(schema="sledgehammer.screens/1" if screens else "sledgehammer.play/1",
                       ms=4000, build="a", start=7, dropped=1, left_out=0, from_ms=1000)
        if not screens:
            session["memory_ms"] = 2000
        bridge.write(self.root / "session.json", session)
        with (self.root / "visual.jsonl").open("w", encoding="utf-8") as stream:
            for n, label in enumerate(["play", "mark", "transition", "after"]):
                name = f"{n}-{label}.jpg"
                (self.root / name).touch()
                print(json.dumps(dict(type="frame", captured_ms=n*1000, game_window=True,
                                      session="play", file=name)), file=stream)

    @staticmethod
    def scanner(pictures):
        for n, (t, path) in enumerate(pictures):
            yield t, path, both(f"Health {10-n}", "<script>oops()</script>")

    def test_highlights_preserve_marks_and_clocks_without_learning_outside_memory(self):
        self.recording()
        bridge.write(self.root / "capture.json", dict(schema="sledgehammer.capture/1", blank=3, marks=1,
                                                      unavailable=2, duplicates=4, trouble=["<test>"],
                                                      missed_heartbeats=2))
        out = self.root / "review"
        stats = timeline.review(self.root, out, self.scanner)
        self.assertEqual((stats["frames"], stats["highlights"], stats["notes"]), (4, 4, 2))
        notes = list(timeline.entries(out / "notes.jsonl"))
        self.assertEqual([n["t_ms"] for n in notes], [1000, 2000])
        rows = list(timeline.entries(out / "timeline.jsonl"))
        self.assertEqual([r["reasons"][0] for r in rows], ["start", "mark", "transition", "after"])
        self.assertEqual(rows[2]["previous"], {"hud.health": "9"})
        html = (out / "index.html").read_text(encoding="utf-8")
        self.assertIn("&lt;script&gt;", html)
        self.assertNotIn("<script>oops()", html)
        self.assertIn('href="../1-mark.jpg"', html)
        self.assertIn("Incomplete coverage", html)
        self.assertIn("Skipped 4 duplicate and 3 blank frames", html)
        self.assertIn("Missed monitor updates · 2", html)
        self.assertIn("&lt;test&gt;", html)

    def test_screens_only_uses_all_frames_and_never_runs_the_memory_reader(self):
        self.recording(screens=True)
        with patch.object(passive, "review", side_effect=lambda p, out: timeline.review(p, out, self.scanner)), \
                patch.object(passive, "command") as command:
            passive.analyze(Path("tool"), self.root, True, None)
            command.assert_not_called()
        self.assertEqual(bridge.read(self.root / "review/summary.json")["notes"], 4)

    def test_saved_frames_without_text_are_distinct_from_capture_loss(self):
        self.recording(screens=True)
        out = self.root / "review"
        def scanner(pictures):
            for (t, path), passes in zip(pictures, [both(), both("Text"), both("Gold 8"),
                                                    [[row("Price 8")], [row("Price 6")]]], strict=True):
                yield t, path, passes
        stats = timeline.review(self.root, out, scanner)
        self.assertEqual(stats["ocr"], dict(no_text=1, digits_on_both=2, withheld={"different_values": 1}))
        self.assertEqual((stats["frames"], stats["uncertain"], stats["notes"]), (4, 1, 1))
        markup = (out / "index.html").read_text(encoding="utf-8")
        self.assertIn("OCR found no text in 1 of 4 saved pictures", markup)
        self.assertIn("hud.price (different values)", markup)

    def test_large_menus_preserve_all_rows_and_limit_automatic_labels(self):
        self.recording()

        def scanner(pictures):
            for i, (t, path) in enumerate(pictures):
                yield t, path, both(*(f"Item{chr(65+n//26)}{chr(65+n%26)} 4" for n in range(60)), f"Zed {i}")

        out = self.root / "review"
        stats = timeline.review(self.root, out, scanner)
        self.assertEqual(stats["omitted_labels"], 29)
        self.assertEqual(stats["notes"], 64)
        self.assertIn("hud.zed", {n["id"] for n in timeline.entries(out / "notes.jsonl")})
        self.assertEqual(len(next(timeline.entries(out / "timeline.jsonl"))["values"]), 61)

    def test_reuse_only_complete_passes_for_same_engine_image_order_and_session(self):
        self.recording()
        first = review_cache.Frames(self.root, "ocr/1 en")
        def scan(_):
            return both("Gold 23")
        def interrupted(_):
            raise InterruptedError
        self.assertEqual(first.read(0, b"a", scan), scan(None))
        with self.assertRaises(InterruptedError):
            first.read(1, b"b", interrupted)
        resumed = review_cache.Frames(self.root, "ocr/1 en")
        self.assertEqual(resumed.read(0, b"a", interrupted), scan(None))
        resumed.read(1, b"b", scan)
        self.assertEqual((resumed.hits, resumed.misses), (1, 1))
        for name in ("ocr/1 de", "ocr/1 en"):
            with self.assertRaises(InterruptedError):
                review_cache.Frames(self.root, name).read(0, b"a" if name.endswith("de") else b"c", interrupted)
        (resumed.root / "0.json").write_text("{")
        resumed.read(0, b"a", scan)
        self.assertEqual(resumed.misses, 2)
        for name in ("visual.jsonl", "session.json"):
            path = self.root / name
            original = path.read_bytes()
            path.write_bytes(original + b"\n")
            with self.assertRaises(InterruptedError):
                review_cache.Frames(self.root, "ocr/1 en").read(0, b"a", interrupted)
            path.write_bytes(original)
        with self.assertRaises(ValueError):
            resumed.read(3, b"a", lambda _: [[row("Gold 50")]])
        self.assertFalse((resumed.root / "3.json").exists())

    def test_incomplete_or_reordered_review_never_publishes_a_receipt(self):
        self.recording()
        for name, change in [("reordered", reversed), ("truncated", lambda p: p[:-1])]:
            with self.assertRaises(ValueError):
                timeline.review(self.root, self.root / name, lambda p: self.scanner(change(p)))
            self.assertFalse((self.root / name / "sources.json").exists())

    def test_paired_scales_at_different_locations_are_not_one_observation(self):
        details = {}
        _, good, misses = timeline.interpret([[row("Gold 33", 200)], [row("Gold 33", 280)]], details)
        self.assertFalse(good)
        self.assertEqual(misses, ["hud.gold"])
        self.assertEqual([i["x"] for i in details["hud.gold"]], [200, 280])

    def test_reject_incomplete_and_misplaced_review(self):
        self.recording()
        with self.assertRaises(ValueError):
            timeline.review(self.root, self.root.parent / "other", self.scanner)
        (self.root / "session.json").write_text('{"schema":"sledgehammer.play/1"}', encoding="utf-8")
        with self.assertRaises(ValueError):
            timeline.review(self.root, self.root / "review", self.scanner)

    def test_existing_results_and_review_are_preserved(self):
        self.recording()
        (self.root / "review").mkdir()
        bridge.write(self.root / "learned.json", {"existing": True})
        with patch.object(passive, "review", side_effect=lambda p, out: timeline.review(p, out, self.scanner)), \
                patch.object(passive, "command") as command:
            passive.analyze(Path("tool"), self.root, True, None)
            command.assert_not_called()
        self.assertTrue((self.root / "review-2/index.html").exists())
        self.assertEqual(bridge.read(self.root / "learned.json"), {"existing": True})

    def test_background_status_is_replaced(self):
        passive.status(self.root, "recording")
        passive.status(self.root, "failed", reason="refused")
        self.assertEqual(bridge.read(self.root / "status.json")["reason"], "refused")
        self.assertFalse((self.root / "status.part").exists())

    def test_snapshot_preserves_an_empty_result_and_reports_coverage(self):
        args = passive.parse(["snapshot", "Hero.exe"])
        def no_list(cmd, log, **kwargs):
            log.write_text("20 MB of data copied, 1 MB of them could not be read", encoding="utf-8")
            raise RuntimeError("error: types: no list of types found in this game's data")
        with patch.object(passive, "command", side_effect=no_list) as command:
            passive.execute(args, self.root)
        command.assert_called_once()
        self.assertEqual(bridge.read(self.root / "summary.json"),
                         dict(copy_mib=20, unread_mib=1, build=None, snapshot="no list detected"))

    def test_refusal_does_not_retry(self):
        args = passive.parse(["snapshot", "Hero.exe"])
        with patch.object(passive, "command", side_effect=RuntimeError("refused")) as command, \
                self.assertRaisesRegex(RuntimeError, "refused"):
            passive.execute(args, self.root)
        command.assert_called_once()
        self.assertFalse((self.root / "summary.json").exists())

    def test_pending_snapshot_can_be_cancelled_before_reading_anything(self):
        args = passive.parse(["snapshot", "Hero.exe", "--wait", "30", "--delay", "20"])
        (self.root / "stop").touch()
        with patch.object(passive, "command") as command, patch.object(passive, "running") as running:
            self.assertEqual(passive.execute(args, self.root), "cancelled")
        command.assert_not_called()
        running.assert_not_called()

    def test_restart_in_loading_delay_does_not_attach_to_another_process(self):
        with patch.object(passive, "running", side_effect=[2, 3]), \
                patch.object(passive.time, "monotonic", side_effect=[0, 0, 3]), \
                self.assertRaisesRegex(RuntimeError, "restarted"):
            passive.wait_for_game("Hero.exe", 10, 2, self.root)

    def test_memory_pressure_suppresses_automatic_analysis(self):
        args = passive.parse(["play", "Hero.exe"])
        bridge.write(self.root / "capture.json", dict(low_memory=True))
        with patch.object(passive, "command"), patch.object(passive, "analyze") as analyze:
            result = passive.execute(args, self.root)
        self.assertEqual(result, "saved under memory pressure")
        analyze.assert_not_called()

    def test_executable_and_game_library_reports_keep_distinct_builds(self):
        game = self.root / "installation"
        game.mkdir()
        (game / "Example.exe").touch()
        (game / "Engine.dll").touch()
        def scan(argv, log):
            if argv[1] == "first-look":
                self.assertIn("--no-save", argv)
                bridge.write(argv[-1], dict(schema="sledgehammer.first-look/1", main="Example.exe",
                                            home="Engine.dll", modules=[], modules_left_out=0,
                                            databases=[], type_maps=[], plan=[]))
            else:
                bridge.write(argv[-1], dict(schema="sledgehammer.frozen-types/1", build=argv[2].name, types=[]))
        with patch.object(passive, "command", side_effect=scan):
            passive.files(Path("tool"), game, self.root)
        summary = bridge.read(self.root / "summary.json")
        self.assertEqual(summary["build"], "Example.exe")
        self.assertEqual(summary["home_inventory"]["build"], "Engine.dll")
        self.assertTrue((self.root / "home/index.html").is_file())

    def test_type_catalog_counts_readable_names_and_escapes_game_text(self):
        report = dict(schema="sledgehammer.frozen-types/1", build="a",
                      types=[dict(name="#aaa", fields=[dict(name="Gold", grade="lead", offset=4)]),
                             dict(name="<script>oops()</script>", fields=[dict(name="#112", grade="sure", offset=2),
                                                                         dict(name="HP", grade="sure", offset=3)])],
                      functions=[dict(name="Do")], values=[dict(values=[["Fast", 3]])])
        path = self.root / "data.json"
        bridge.write(path, report)
        result = knowledge.catalog(self.root, {"data": path}, {})
        self.assertEqual(result["data"], dict(types=2, fields=3, named_types=1, named_fields=2,
                                              unnamed_types_with_named_fields=1,
                                              named_sure_fields=1, functions=1, choices=1))
        page = (self.root / "index.html").read_text(encoding="utf-8")
        self.assertNotIn("<script>oops()", page)
        self.assertIn("&lt;script&gt;", page)

    def test_related_counts_distinct_uncommon_identifiers_and_never_assigns_names(self):
        def record(name, *fields):
            return dict(name=name, fields=[dict(name=f) for f in fields])
        types = [record("#1", "A", "B", "#3", "Used", "A"), record("Known", "A", "B", "#3", "Used"),
                 record("Other", "A", "B", "Used", "Used")] + [record("", "Used") for _ in range(12)]
        result = list(knowledge.related(dict(types=types)))
        self.assertEqual(result, [dict(types=["#1", "Known"], rows=[0, 1], shared=["#3", "A", "B"])])
        self.assertEqual(types[0]["name"], "#1")

    def test_compare_only_completed_same_build_unambiguous_named_types(self):
        folder = self.root / "passive-files-sample"
        folder.mkdir()
        a = folder / "data.json"
        b = self.root / "snapshot.json"
        report = dict(schema="sledgehammer.frozen-types/1", build="a")
        bridge.write(a, dict(report, types=[dict(name="Hero", fields=[dict(name="Coins", offset=4)]),
                                            dict(name="Twin"), dict(name="Twin"), dict(name="#old")]))
        bridge.write(b, dict(report, types=[dict(name="Hero", fields=[dict(name="Coins", offset=8)]),
                                            dict(name="Twin"), dict(name="New"), dict(name="#new")]))
        self.assertIsNone(knowledge.baseline(self.root, "a"))
        passive.status(folder, "finished")
        self.assertEqual(knowledge.baseline(self.root, "a"), a)
        self.assertIsNone(knowledge.baseline(self.root, "b"))
        diff = knowledge.compare(b, a)
        self.assertEqual(diff["added"], ["New"])
        self.assertEqual(diff["absent"], [])
        self.assertEqual(diff["shared"], 2)
        self.assertEqual(diff["comparable_types"], 1)
        self.assertEqual(diff["field_changes"], [dict(type="Hero", absent=[("Coins", 4)], added=[("Coins", 8)])])
        c = self.root / "other.json"
        bridge.write(c, dict(report, build="other", types=[]))
        with self.assertRaises(ValueError):
            knowledge.compare(b, c)

    def test_rdr2_requires_explicit_story_mode_and_safe_limits(self):
        for argv in (["play", "RDR2.exe"], ["snapshot", "rdr2.exe"], ["play", "*.exe"],
                     ["play", "other/game.exe"], ["play", "Hero.exe", "--interval", "0"],
                     ["play", "Hero.exe", "--screens-only", "--earlier", "old"],
                     ["snapshot", "Hero.exe", "--wait", "-1"]):
            with redirect_stderr(StringIO()), self.assertRaises(SystemExit):
                passive.parse(argv)
        args = passive.parse(["play", "RDR2.exe", "--story-mode", "--background"])
        self.assertFalse(args.voice)
        self.assertTrue(args.background)

    def test_identity_mismatch_aborts_before_reading_any_frames(self):
        self.recording()
        path = self.root / "prior.json"
        bridge.write(path, dict(schema="sledgehammer.learned/1", build="a", start=7))
        with patch.object(passive, "review") as review, self.assertRaises(ValueError):
            passive.analyze(Path("tool"), self.root, True, path)
        review.assert_not_called()

    def test_automatic_comparison_excludes_stale_unrelated_and_same_launch_reports(self):
        prior = self.root / "passive-play-old"
        prior.mkdir()
        (prior / "review").mkdir()
        notes = self.root / "notes.jsonl"
        notes.write_text('{"id":"hud.gold"}\n', encoding="utf-8")
        old = dict(schema="sledgehammer.play/1", build="a", start=2)
        bridge.write(prior / "session.json", old)
        learned = prior / "learned.json"
        bridge.write(learned, dict(schema="sledgehammer.learned/1", build="a", start=2))
        for file in ["memory.bin", "changes.bin", "visual.jsonl", "review/notes.jsonl", "review/timeline.jsonl"]:
            (prior / file).touch()
        empty = bridge.fingerprint(prior / "memory.bin")
        bridge.write(prior / "review/sources.json",
                     dict(session_sha256=bridge.fingerprint(prior / "session.json"),
                          visual_sha256=empty, timeline_sha256=empty, notes_sha256=empty))
        bridge.write(prior / "review/analysis.json",
                     dict(schema="sledgehammer.passive-analysis/1", build="a", start=2,
                          inputs=review_cache.analysis_inputs(prior / "review"),
                          labels=["hud.gold"], learned_sha256=bridge.fingerprint(learned)))
        def match(**overrides):
            session = dict(old, start=3)
            session.update(overrides)
            return passive.earlier_match(self.root, self.root / "new", session, notes)
        self.assertIsNone(match())
        passive.status(prior, "finished")
        self.assertEqual(match(), learned)
        self.assertIsNone(match(start=2))
        self.assertIsNone(match(build="b"))
        notes.write_text('{"id":"hud.other"}\n', encoding="utf-8")
        self.assertIsNone(match())
        notes.write_text('{"id":"hud.gold"}\n', encoding="utf-8")
        (prior / "memory.bin").write_bytes(b"changed")
        self.assertIsNone(match())
        (prior / "memory.bin").write_bytes(b"")
        learned.write_text("{}", encoding="utf-8")
        self.assertIsNone(match())

    def test_automatic_comparison_only_for_full_play_after_recording(self):
        for flags, auto in [([], True), (["--fresh"], False)]:
            args = passive.parse(["play", "Hero.exe", *flags])
            with patch.object(passive, "command") as command, patch.object(passive, "analyze") as analyze:
                passive.execute(args, self.root)
            self.assertNotIn("--follow", command.call_args.args[0])
            self.assertEqual(analyze.call_args.kwargs["auto_compare"], auto)


if __name__ == "__main__":
    unittest.main()
