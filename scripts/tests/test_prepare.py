"""Offline orchestration tests. The external tools are replaced by strict local stand-ins."""
from contextlib import redirect_stderr, redirect_stdout
from copy import deepcopy
from io import StringIO
import json
from pathlib import Path
import shutil
import subprocess
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_review_ledger import SyntheticReviews
import assessment
import deterministic
import prepare
from bridge import fingerprint, write
from ledger import atomic, document, private_reads
from prepare_status import writer
from review_cache import digest, encode


class PreparationTest(SyntheticReviews, unittest.TestCase):
    def setUp(self):
        super().setUp()
        self.game = self.root / "install with spaces"
        self.game.mkdir()
        self.exe = self.game / "closed.exe"
        self.exe.write_bytes(b"inert")
        self.build = fingerprint(self.exe)
        self.tools = self.root / "tools"
        self.tools.mkdir()
        self.fx = self.tools / "fablex.exe"
        for name in ("fablex.exe", "sledgehammer-autopilot.exe", "sledgehammer-discover.exe"):
            (self.tools / name).write_bytes(b"tools")
        self.work = self.root / "private"
        self.folder = prepare.location(self.game, self.work)
        self.args = [str(self.game), "--workspace", str(self.work), "--tools", str(self.tools),
                     "--want", str(self.want), "--fablex", str(self.fx), "--json"]
        self.stage = "ready"
        self.consumer_pass = False
        self.mutate = None
        self.calls = []
        for name, stub in (("invoke", self.invoke), ("offline_library", self.library)):
            ctx = patch.object(prepare, name, side_effect=stub)
            ctx.start()
            self.addCleanup(ctx.stop)

    def invoke(self, command, log, **options):
        self.calls.append(command[1])
        if command[1] == "game":
            self.assertEqual(command[2], self.game)
            self.assertNotIn("--enable-live", command)
            offset = int(command[command.index("--candidate-offset") + 1]) if "--candidate-offset" in command else 0
            return dict(schema="sledgehammer.game/1", status=self.stage, files=dict(recording=False),
                        progress=dict(finished=True, stale=False, suggestions=4), selected=self.exe.name,
                        candidates=[dict(path=self.exe.name)], candidate_offset=offset, candidate_count=13,
                        next_offset=12 if not offset else None, next_action="Choose a relative --exe.",
                        local=dict(exe=str(self.exe)), build=fingerprint(self.exe),
                        installation_digest=fingerprint(self.exe))
        self.assertEqual(command[:2], [self.fx, "addrlib"])
        self.assertEqual(command[command.index("--exe") + 1], self.exe)
        self.assertNotIn("--write", command)
        if command[2] == "validate":
            return
        self.assertEqual(command[2], "readiness")
        table = command[command.index("--table") + 1]
        record = dict(schema="fablex.addrlib-readiness/1", scope="exact_exe", known_build=True,
                      passed=self.consumer_pass, blockers=[] if self.consumer_pass else ["missing functions"],
                      canary="not_supplied", exe_sha256=fingerprint(self.exe),
                      table_digest="sha256:" + fingerprint(table))
        if self.mutate:
            self.mutate(record, table)
        return subprocess.CompletedProcess(command, int(not self.consumer_pass) * 2, json.dumps(record).encode())

    def library(self, tools, game, want, work, log, *, evidence, played, exe, packs, types):
        self.calls.append("library")
        self.assertEqual((tools, game, want, exe), (self.tools, self.game, self.want, self.exe.name))
        self.assertEqual(bool(evidence), bool(played))
        work.mkdir(exist_ok=True)
        roles = [d["role"] for d in document(evidence)["decisions"] if d["eligible"]] if played else []
        build = fingerprint(self.exe)
        for path in types:
            if document(path)["build"] != build:
                raise ValueError("wrong_build")
        atomic(work / "state.json", dict(exe=str(self.exe), build=build))
        table = dict(game="fixture", builds={build: dict(offsets=dict.fromkeys(roles, 7000))},
                     ids={k: dict(kind="data") for k in roles})
        atomic(work / "ids.json", table)
        return dict(systems=1, ids=len(roles), drafts=len(roles), types=len(types))

    def run_cli(self, *args, code=0):
        out, err = StringIO(), StringIO()
        with redirect_stderr(err), redirect_stdout(out):
            self.assertEqual(prepare.main([*self.args, *map(str, args)]), code, err.getvalue())
        if code == 1:
            self.assertFalse(out.getvalue())
            return
        response = json.loads(out.getvalue())
        self.assertEqual(Path(response.pop("workspace")), self.folder)
        self.assertEqual(response, document(self.folder / "current.json"))
        page = document(self.folder / "status.json")
        self.assertTrue(page["finished"])
        self.assertEqual(page["phase"], response["status"])
        if response["status"] in ("empty", "private"):
            self.assertEqual(page["hint"], response["next_action"])
            self.assertEqual(page["supporting"], len(response["supporting_ids"]))
        else:
            self.assertEqual(page["hint"], "")
        self.assertNotIn(str(self.root), json.dumps(page))
        self.assertFalse(response["recording"] or response["release_allowed"])
        self.assertEqual(response.get("verified", 0), 0)
        return response

    def launches(self):
        first = self.session(1, build=self.build)
        return [first, self.session(2, build=self.build, prior=first),
                self.session(3, build=self.build, prior=first)]

    def test_zero_ids_validate_but_never_release(self):
        report = self.run_cli()
        self.assertEqual((report["required"], report["covered"], report["status"]), (2, 0, "empty"))
        self.assertNotIn("table", report)
        self.assertTrue(report["checks"]["validated"])
        self.assertFalse(report["checks"]["passed"])
        self.assertEqual(report["missing"], ["character.health", "player.gold"])
        self.assertEqual(len(report["requests"]), 4)
        self.assertEqual(report["requests"]["player"]["reason"], "missing_owner")
        self.assertEqual(report["requests"]["character.max_health"]["need"], "nice")

    def test_roles_with_alternative_ids_and_system_names_count_once(self):
        manifest = dict(things={"player": dict(root="world.player", need="must")},
                        values={"hp": dict(reads="read_hp", need="must"), "price": dict(need="nice")},
                        functions={"save": dict(need="must")}, systems={"health": {}, "money": {}})
        checks = prepare.coverage(manifest, ["world.player", "hp", "read_hp", "price"], {})
        self.assertEqual((len(checks["requests"]), checks["requested_systems"]), (4, 2))
        self.assertEqual((checks["covered"], checks["required"], checks["verified"]), (2, 3, 0))
        self.assertEqual(checks["missing"], ["save"])
        self.assertEqual(checks["requests"]["save"]["reason"], "missing_behavior")
        self.assertEqual(checks["requests"]["hp"]["present"], ["hp", "read_hp"])

    def test_seeded_comparison_rejects_any_report_difference(self):
        self.assertEqual(deterministic.layout(270, 2), deterministic.layout(270, 2))
        self.assertNotEqual(deterministic.layout(270, 2), deterministic.layout(270, 1))
        self.assertNotEqual(deterministic.layout(270, 2), deterministic.layout(472, 2))
        self.assertEqual(len(set(deterministic.layout(270, 2))), 7)

        def inconsistent(root, *_):
            root.mkdir()
            result = {"table": "same", "evidence": root.name}
            write(root / "score.json", result)
            return result

        with patch.object(deterministic, "check", side_effect=inconsistent):
            with self.assertRaisesRegex(ValueError, "repetitions_differ"):
                deterministic.repeat(self.root, self.tools, self.root, self.fx, 270, 2)

    def test_reading_score_checks_values_missing_and_extra_labels(self):
        def literal(frames):
            for t, image in frames:
                yield t, image, [[dict(text="Player Gold 73"), dict(text="Price 12"), dict(text="Buy")]]

        valid = {"shop.player_gold": "73", "shop.price": "12"}
        measured = [dict(t_ms=i * 1000 + 500, values=dict(valid)) for i in range(15)]
        del measured[0]["values"]["shop.player_gold"]
        measured[1]["values"]["shop.price"] = "21"
        measured[2]["values"]["shop.other"] = "12"
        measured[0]["ocr"] = dict(withheld={"shop.player_gold": "one_scale_only"})
        differences = []
        self.assertEqual(deterministic.grade_readings(literal, measured, differences),
                         dict(frames=15, expected=30, correct=28, wrong=2, missed=1))
        self.assertEqual([(x["t_ms"], x["expected"], x["observed"], x["reason"]) for x in differences],
                         [(500, "73", None, "one_scale_only"), (1500, "12", "21", "mismatch"),
                          (2500, None, "12", "mismatch")])
        with self.assertRaises(ValueError):
            deterministic.grade_readings(literal, measured[:-1])

    def test_automatic_predictions_are_bound_to_the_current_inputs(self):
        reference = dict(schema="sledgehammer.trial-reference/1", exposure="synthetic",
                         build=self.build, wanted_sha256=fingerprint(self.want), nonce="1" * 64,
                         cases=dict(a=dict(target="player.gold", expected=7000, profile="unknown"),
                                    b=dict(target="character.health", expected=None, profile="unknown")))
        plan = assessment.freeze(reference)
        self.run_cli()
        empty = assessment.collect(plan, self.folder, 0)
        self.assertEqual(empty["choices"], dict(a=None, b=None))
        a, b, c = self.launches()
        active = self.run_cli("--review", b, "--review", a, "--review", c)
        observed = assessment.collect(plan, self.folder, 0)
        self.assertEqual(observed["choices"], dict(a=7000, b=None))
        self.assertNotEqual(empty["prepared_sha256"], observed["prepared_sha256"])
        self.assertEqual(len(set(observed["prepared_sha256"].values())), 1)
        sent = assessment.submit(plan, observed)
        report = assessment.score(plan, sent, reference, assessment.stamp(sent))
        self.assertEqual(report["counts"], dict(correct=1, withheld=1, missed=0, wrong=0))
        with self.assertRaisesRegex(ValueError, "incomplete_sources"):
            assessment.submit(plan, dict(observed, prepared_sha256={}))
        with self.assertRaisesRegex(ValueError, "unusable_preparation"):
            assessment.collect(dict(plan, exposure="unseen_reported"), self.folder, 0)
        with self.assertRaisesRegex(ValueError, "one_condition_per_workspace"):
            assessment.collect(dict(plan, cases=dict(plan["cases"], c=plan["cases"]["a"])), self.folder, 0)
        with writer(self.folder), self.assertRaises(RuntimeError):
            assessment.collect(plan, self.folder, 0)
        for file in (self.folder / active["table"], self.folder / self.build / "observations.jsonl",
                     self.folder / self.build / "evidence.json"):
            saved = file.read_bytes()
            file.write_bytes(saved + b" ")
            with self.assertRaises(ValueError):
                assessment.collect(plan, self.folder, 0)
            file.write_bytes(saved)
        atomic(self.folder / "current.json", dict(active, reports="../other"))
        with self.assertRaisesRegex(ValueError, "unsafe_report_path"):
            assessment.collect(plan, self.folder, 0)
        atomic(self.folder / "current.json", dict(active, status="failed"))
        with self.assertRaisesRegex(ValueError, "unusable_preparation"):
            assessment.collect(plan, self.folder, 0)

    def test_snapshot_stages_are_private_deduplicated_and_bound_to_one_build(self):
        menu = self.root / "menu"
        menu.mkdir()
        report = menu / "types.json"
        write(report, dict(build=self.build))
        self.assertIn("--menu", self.run_cli()["next_action"])
        self.assertIn("--idle", self.run_cli("--menu", menu)["next_action"])
        repeated = self.run_cli("--idle", report)
        self.assertEqual((repeated["types"], repeated["distinct_snapshots"]), (1, 1))
        self.assertEqual(self.run_cli()["snapshots"], repeated["snapshots"])
        atomic(report, dict(build="a" * 64))
        self.run_cli(code=1)
        self.run_cli("--idle", report, "--menu", menu, code=1)
        self.assertNotIn("table", document(self.folder / "current.json"))

    def test_memory_of_reviews_survives_permutation_and_late_contradiction(self):
        a, b, c = self.launches()
        self.assertEqual(self.run_cli("--review", a)["status"], "empty")
        self.assertEqual(self.run_cli("--review", b)["status"], "empty")
        draft = self.run_cli("--review", c, "--review", b)
        self.assertEqual((draft["ids"], draft["covered"], draft["added"]), (["player.gold"], 1, 1))
        replay = self.run_cli("--review", c, "--review", b, "--review", a)
        self.assertEqual(replay["added"], 0)
        self.assertEqual(replay["table_sha256"], draft["table_sha256"])
        self.assertEqual(replay["evidence_sha256"], draft["evidence_sha256"])
        self.assertTrue(replay["injected"])
        fourth = self.session(4, build=self.build, prior=a, spot=1234)
        self.assertNotIn("table", self.run_cli("--review", fourth))
        retry = self.run_cli("--review", a, "--review", b, "--review", c)
        self.assertNotIn("table", retry)
        self.assertEqual((retry["launches"], retry["status"]), (4, "empty"))

    def test_prior_table_is_not_current_on_missing_or_changed_evidence(self):
        a, b, c = self.launches()
        initial = self.run_cli("--review", a, "--review", b, "--review", c)
        self.assertIn("table", initial)
        image = b.parent / "1.png"
        saved = image.read_bytes()
        for action in (lambda: image.unlink(), lambda: image.write_bytes(b"tampered")):
            action()
            blocked = self.run_cli(code=2)
            self.assertEqual(blocked["status"], "blocked")
            self.assertNotIn("table", blocked)
            image.write_bytes(saved)
            self.assertEqual(self.run_cli()["table_sha256"], initial["table_sha256"])
        self.exe.write_bytes(b"patch")
        fresh = self.run_cli()
        self.assertEqual(fresh["launches"], 0)
        self.assertNotIn("table", fresh)
        self.run_cli("--review", a, code=1)
        self.assertEqual(document(self.folder / "current.json")["status"], "failed")

    def test_removed_installation_revokes_an_active_table(self):
        a, b, c = self.launches()
        self.assertIn("table", self.run_cli("--review", a, "--review", b, "--review", c))
        self.game.rename(self.root / "moved install")
        self.run_cli(code=1)
        self.assertEqual(document(self.folder / "current.json")["status"], "failed")
        self.assertNotIn("table", document(self.folder / "current.json"))

    def test_dependent_ids_are_bound_to_the_observed_read_and_never_count_as_roots(self):
        location = dict(root=0x80, steps=[40], offset=12, type="i32")
        decision = dict(role="gold", eligible=True, starts=[1, 2, 3], reason="reviewable",
                        location_sha256=digest(encode(location)))
        table = dict(ids=dict(gold=dict(kind="field_offset", field=dict(type="i32")),
                              gold_root=dict(kind="data"),
                              gold_root_way_1=dict(kind="field_offset", field=dict(type="ptr"))),
                     builds=dict(x=dict(offsets=dict(gold="0xC", gold_root="0x80", gold_root_way_1="0x28"))))
        self.assertEqual(private_reads(table, "x", [decision]), {"gold": location})
        for change in (lambda t: t["builds"]["x"]["offsets"].update(gold_root="0x84"),
                       lambda t: t["builds"]["x"]["offsets"].update(gold_root_way_1=44),
                       lambda t: t["ids"]["gold_root_way_1"]["field"].update(type="u32"),
                       lambda t: t["ids"]["gold"]["field"].update(type="f32"),
                       lambda t: t["ids"].update(other=dict(kind="data")),
                       lambda t: t.update(gameplay=dict(items={"currency": {}}))):
            broken = deepcopy(table)
            change(broken)
            with self.assertRaises(ValueError):
                private_reads(broken, "x", [decision])
        direct = deepcopy(table)
        del direct["ids"]["gold_root_way_1"]
        del direct["builds"]["x"]["offsets"]["gold_root_way_1"]
        location["steps"] = []
        decision["location_sha256"] = digest(encode(location))
        self.assertEqual(private_reads(direct, "x", [decision]), {"gold": location})

    def test_getters_keep_the_exact_observed_type_scale_and_path(self):
        wanted = dict(game="fixture", values={"hp": dict(reads="get_health")})
        path = self.root / "table.json"
        for indirect in (False, True):
            location = dict(root=32, steps=[], offset=20, type="i32") if indirect else 32
            decision = dict(role="hp", eligible=True, starts=[1, 2, 3], reason="reviewable",
                            representation=dict(type="i32", divide=100), location_sha256=digest(encode(location)))
            if indirect:
                getter = dict(kind="field", object=["hp_root"], field="hp", divide=100)
                ids = dict(hp=dict(kind="field_offset", field=dict(type="i32")), hp_root=dict(kind="data"))
                offsets = dict(hp=20, hp_root=32)
                changes = [dict(getter, divide=10), dict(getter, field="hp_root"), dict(getter, object=[])]
            else:
                getter = dict(kind="global", parts=[dict(data="hp", type="i32", divide=100)])
                ids = dict(hp=dict(kind="data"))
                offsets = dict(hp=32)
                changes = [dict(getter, parts=[dict(getter["parts"][0], **update)])
                           for update in (dict(type="f32"), dict(divide=10), dict(data="other"))]
            table = dict(game="fixture", builds=dict(x=dict(offsets=offsets)), ids=ids,
                         gameplay=dict(functions=dict(get_health=getter)))
            args = (path, "x", wanted, dict(ids=len(ids), drafts=1), dict(decisions=[decision]))
            atomic(path, table)
            self.assertEqual(prepare.check_table(*args), (["hp"], ["hp_root"] if indirect else []))
            for change in changes:
                table["gameplay"]["functions"]["get_health"] = change
                atomic(path, table)
                with self.assertRaisesRegex(ValueError, "unexpected_draft"):
                    prepare.check_table(*args)
            decision["representation"]["divide"] = True
            with self.assertRaisesRegex(ValueError, "unexpected_read_type_or_scale"):
                prepare.check_table(*args)

    def test_ambiguous_executable_pause_and_stop_never_reach_the_library(self):
        for stage in ("preparing", "needs_exe", "no_exe", "paused", "stopped"):
            self.stage = stage
            self.assertEqual(self.run_cli(code=2)["status"], stage)
        self.assertEqual(self.calls, ["game"] * 5)

    def test_selection_returns_a_page_and_never_guesses(self):
        self.stage = "needs_exe"
        first = self.run_cli(code=2)
        self.assertEqual(first["candidate_count"], 13)
        self.assertIn("--exe", first["next_action"])
        last = self.run_cli("--candidate-offset", first["next_offset"], code=2)
        self.assertEqual(last["candidates"], [{"path": self.exe.name}])
        self.assertEqual(last["candidate_offset"], 12)
        self.assertIsNone(last["next_offset"])
        self.run_cli("--candidate-offset", -1, code=1)
        self.assertEqual(self.calls, ["game", "game"])

    def test_structural_success_has_no_release_authority(self):
        self.consumer_pass = True
        self.assertTrue(self.run_cli()["checks"]["passed"])
        self.fx.unlink()
        self.assertEqual(self.run_cli(code=2)["status"], "unavailable")

    def test_failed_check_invalidates_previous_pointer(self):
        a, b, c = self.launches()
        self.assertIn("table", self.run_cli("--review", a, "--review", b, "--review", c))
        for mutate in (lambda record, _: record.update(exe_sha256="0" * 64),
                       lambda record, _: record.update(scope="inventory_only"),
                       lambda record, _: record.update(passed=True),
                       lambda record, _: record.update(table_digest="stale"),
                       lambda _, table: table.write_text("{}"),
                       lambda *_: self.fx.write_bytes(b"changed"),
                       lambda *_: (self.tools / "sledgehammer-discover.exe").write_bytes(b"changed")):
            self.mutate = mutate
            self.run_cli(code=1)
            current = document(self.folder / "current.json")
            self.assertEqual(current["status"], "failed")
            self.assertNotIn("table", current)

    def test_auto_import_finds_only_one_completed_analysis_per_matching_launch(self):
        recs = self.root / "recordings"
        recs.mkdir()
        for number, review in enumerate(self.launches(), 1):
            folder = recs / f"passive-play-{number}"
            shutil.copytree(review.parent, folder)
            write(folder / "status.json", {"status": "finished"})
        other = self.session(4, build="b" * 64)
        shutil.copytree(other.parent, recs / "passive-play-other")
        write(recs / "passive-play-other/status.json", {"status": "finished"})
        self.assertEqual(self.run_cli("--recordings", recs)["launches"], 3)
        shutil.copytree(folder / "review", folder / "review-2")
        self.run_cli("--recordings", recs, code=1)
        self.run_cli(code=1)
        self.assertNotIn("table", document(self.folder / "current.json"))

    def test_remembered_root_picks_up_later_contradictions(self):
        recs = self.root / "recordings"
        recs.mkdir()
        reviews = self.launches()
        for number, review in enumerate(reviews, 1):
            folder = recs / f"passive-play-{number}"
            shutil.copytree(review.parent, folder)
            write(folder / "status.json", {"status": "finished"})
        self.assertIn("table", self.run_cli("--recordings", recs))
        fourth = self.session(4, build=self.build, prior=reviews[0], spot=1200)
        folder = recs / "passive-play-4"
        shutil.copytree(fourth.parent, folder)
        write(folder / "status.json", {"status": "recording"})
        self.assertEqual(self.run_cli()["launches"], 3)
        atomic(folder / "status.json", {"status": "finished"})
        closed = self.run_cli()
        self.assertEqual(closed["launches"], 4)
        self.assertNotIn("table", closed)

    def test_workspace_guard_lock_and_installation_boundaries(self):
        with self.assertRaisesRegex(ValueError, "unsafe_workspace"):
            prepare.location(self.game, self.game / "logs")
        self.run_cli()
        original = (self.folder / "current.json").read_bytes()
        with writer(self.folder):
            self.run_cli(code=1)
            other = subprocess.run([sys.executable, prepare.__file__, *self.args], capture_output=True, timeout=20)
            self.assertEqual(other.returncode, 1)
            self.assertIn(b"Workspace in use", other.stderr)
            self.assertFalse(other.stdout)
        self.assertEqual(original, (self.folder / "current.json").read_bytes())
        self.run_cli("--fablex", self.exe, code=1)
        self.assertEqual(set(p.name for p in self.game.iterdir()), {self.exe.name})


if __name__ == "__main__":
    unittest.main()
