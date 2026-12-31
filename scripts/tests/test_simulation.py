"""Negative controls for the synthetic towns, offline consumer and headless engine scorer."""
from collections import Counter
import copy
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "discovery"))
import acceptance
from bridge import fingerprint, read, write
import scorecard
import soak
import towns
import wesnoth


class PairedTowns(unittest.TestCase):
    def setUp(self):
        self.record, self.truth = towns.generate(81, 0)
        self.rows = self.record["evidence"]

    def roles(self):
        return {x["relation"][0] for x in towns.detect(self.record)["links"]}

    def test_identical_counts_different_ties_and_missing_owners(self):
        for seed in (1, 89, 213):
            original, truth = towns.generate(seed, 0)
            alternate, changed = towns.generate(seed, 1)
            self.assertEqual(Counter(r["kind"] for r in original["evidence"]),
                             Counter(r["kind"] for r in alternate["evidence"]))
            self.assertNotEqual(truth["links"], changed["links"])
            for record, key in [(original, truth), (alternate, changed)]:
                prediction = towns.detect(record)
                self.assertFalse(set(prediction["people"]) & set(key["absent"] + key["ambiguous"]))
                score = towns.judge(prediction, key)
                self.assertEqual(score["people"]["unresolved"], 2)
                self.assertEqual(score["links"]["correct"], 4)
                self.assertEqual(score["transitions"]["correct"], 2)
                self.assertFalse(score["blocked_rules"])
                self.assertFalse(score["release_allowed"])
                ids = {e["id"] for e in record["evidence"]}
                for row in prediction["links"] + prediction["transitions"]:
                    self.assertTrue(row["evidence"] and set(row["evidence"]) <= ids)
                    self.assertTrue(row["control"])

    def test_no_corroboration_no_definitive_labels(self):
        self.rows[:] = [r for r in self.rows if r["kind"] not in
                        ("payment", "household", "pair_registered", "incident")]
        result = towns.detect(self.record)
        self.assertEqual(result["links"], [])
        self.assertEqual(result["transitions"], [])
        self.assertEqual({r[0] for r in result["descriptions"]}, {"stable_pair", "recurring_visit", "routine"})

    def test_late_cancellation_and_conflicting_residence(self):
        certificate = next(r for r in self.rows if r["kind"] == "pair_registered")
        home = next(r for r in self.rows if r["kind"] == "household")
        self.rows.extend([dict(certificate, id="cancel", day=8, epoch=1, kind="pair_cancelled"),
                          dict(home, id="conflict", place="elsewhere")])
        self.assertEqual(self.roles(), {"job", "witness_opinion"})

    def test_bystander_reaction_blocks_witness_role(self):
        remote = next(r for r in self.rows if r["kind"] == "incident")["remote"][0]
        for row in self.rows:
            if row["kind"] == "attitude" and row["actors"][0] == remote and row["day"] == 8:
                row["fields"][self.truth["scalar"]] += 1
        self.assertNotIn("witness_opinion", self.roles())

    def test_duplicate_scalar_no_opinion(self):
        for row in self.rows:
            if row["kind"] == "attitude":
                row["fields"].append(row["fields"][self.truth["scalar"]])
        self.assertNotIn("witness_opinion", self.roles())

    def test_duplicate_person_ambiguous_and_duplicate_observation_rejected(self):
        visitor = next(r for r in self.rows if r["kind"] == "person")
        self.rows.append(dict(visitor, id="extra"))
        self.assertNotIn(visitor["actors"][0], towns.detect(self.record)["people"])
        self.rows.append(visitor)
        with self.assertRaisesRegex(ValueError, "repeated"):
            towns.detect(self.record)

    def test_incorrect_label_blocks_the_rule(self):
        result = towns.detect(self.record)
        result["links"].append(dict(relation=["job", self.truth["absent"][0], "forge"]))
        self.assertEqual(towns.judge(result, self.truth)["blocked_rules"], ["job"])


class ConsumerTest(unittest.TestCase):
    def test_hold_counts_roles_separately_from_ids(self):
        wanted = dict(things={"player": dict(need="must", root="world.player")},
                      values={"health": dict(need="must", reads="read_hp")},
                      functions={"save": dict(need="must"), "other": dict(need="optional")})
        table = dict(ids={"health": dict(kind="data")}, builds={"a": dict(offsets={"health": "0x40"})})
        readiness = dict(exe_sha256="a", passed=False, blockers=["example"], canary=False)
        events = dict(build="a", events={"save": dict(status="fixture_supported")})
        report = acceptance.hold(wanted, table, "a", readiness, events)
        self.assertEqual((report["required"], report["distinct_requested_ids"]), (3, 4))
        self.assertEqual((report["covered_requests"], report["verified_requests"]), (1, 0))
        self.assertFalse(report["release_allowed"])
        self.assertIn("calling_contract", report["requests"]["save"]["gaps"])
        with self.assertRaisesRegex(ValueError, "different_build"):
            acceptance.hold(wanted, table, "a", dict(readiness, exe_sha256="b"), events)
        wanted["values"]["save"] = dict(need="must")
        with self.assertRaisesRegex(ValueError, "duplicate_request"):
            acceptance.required(wanted)

    def test_hold_counts_a_moving_field_once_and_rejects_unknown_field_types(self):
        wanted = dict(values={"health": dict(need="must", reads="get_hp")})
        ids = dict(health=dict(kind="field_offset", field=dict(type="i32")),
                   health_root=dict(kind="data"), health_root_way_1=dict(kind="field_offset", field=dict(type="ptr")))
        table = dict(ids=ids, builds={"a": dict(offsets=dict(health="0x4", health_root=44, health_root_way_1=8))})
        readiness = dict(exe_sha256="a", passed=False, blockers=["example"], canary=False)
        events = dict(build="a", events={})
        report = acceptance.hold(wanted, table, "a", readiness, events)
        self.assertEqual((report["table_ids"], report["covered_requests"], report["verified_requests"]), (3, 1, 0))
        ids["health"]["field"]["type"] = "unknown"
        with self.assertRaisesRegex(ValueError, "invalid_field_recipe"):
            acceptance.hold(wanted, table, "a", readiness, events)
        del ids["health_root"]
        with self.assertRaisesRegex(ValueError, "missing_id_or_offset"):
            acceptance.hold(wanted, table, "a", readiness, events)

    def test_duplicate_roles_function_collision_and_conflicting_recipe(self):
        item = dict(role="save", kind="function", offset=9, build="a")
        for changed, reason in [(dict(offset=12), "duplicate_role"), (dict(role="load"), "duplicate_function"),
                                (dict(build="b"), "different_build"),
                                (dict(role="gold", kind="data", calls=True), "conflicting_recipe")]:
            with self.assertRaisesRegex(ValueError, reason):
                acceptance.inspect_recipes([item, dict(item, **changed)], "a")

    def test_changed_private_evidence_withdraws_the_candidate(self):
        with tempfile.TemporaryDirectory() as name:
            folder = Path(name)
            manifest = folder / "want.json"
            write(manifest, {})
            log = folder / "observations.jsonl"
            log.write_text("{}\n")
            snapshot = folder / "evidence.json"
            write(snapshot, dict(build="a", wanted_sha256=fingerprint(manifest), summary=dict(blocked=False),
                                 observations_sha256=fingerprint(log),
                                 decisions=[dict(role="gold", eligible=True, starts=[1, 2, 3], reason="reviewable")]))
            relative = Path("libraries") / fingerprint(snapshot) / "ids.json"
            table = folder / relative
            table.parent.mkdir(parents=True)
            write(table, dict(ids={"gold": {}}, builds={"a": dict(offsets={"gold": 4})}))
            write(folder / "current.json", dict(build="a", status="private_draft", table=str(relative),
                                                evidence_sha256=fingerprint(snapshot), ids_sha256=fingerprint(table)))
            self.assertEqual(acceptance.current_table(folder, "a", manifest), table.resolve())
            with self.assertRaisesRegex(ValueError, "inactive_candidate"):
                acceptance.current_table(folder, "b", manifest)
            table.write_text("{}")
            with self.assertRaisesRegex(ValueError, "stale_table"):
                acceptance.current_table(folder, "a", manifest)
            log.write_text("changed")
            with self.assertRaisesRegex(ValueError, "stale_candidate"):
                acceptance.current_table(folder, "a", manifest)


def mock_bundle():
    """Only test a recheck of hand-built numbers. There is no engine installed or started here."""
    spec = read(wesnoth.PROTOCOL)
    frozen = dict(schema="sledgehammer.wesnoth-rehearsal/1", version="mock", protocol=fingerprint(wesnoth.PROTOCOL),
                  detector=fingerprint(Path(wesnoth.__file__)), binary="b"*64, exposure=spec["exposure"],
                  scope=spec["scope"], approved=False, addresses=0, excluded=spec["absent_evidence"], trials=[])
    score = dict(frozen, trials=[], passed=True)
    frozen["sealed"] = []
    runs = []
    for i in range(spec["launches"]):
        positions = list(wesnoth.SIGNALS)
        positions = positions[i:] + positions[:i]
        events, source = wesnoth.scenario(i, positions)
        ref = dict(order=positions, events=events)
        lock = dict(reference=hashlib.sha256(json.dumps(ref, indent=2, sort_keys=True).encode()).hexdigest(),
                    scenario=hashlib.sha256(source.encode()).hexdigest())
        frozen["sealed"].append(lock)
        values = dict(zip(wesnoth.SIGNALS, [100, 40, 20, 40, 50, 40, 14, 2]))
        rows = []
        for event in events:
            if event == "recruit":
                values["side.treasury"] -= 14
                values["unit_count"] += 1
            elif event.startswith("injure_"):
                values[event[7:] + ".health"] -= 3
            elif event.startswith("focus_"):
                values["selected_health"] = values[event[6:] + ".health"]
            elif event == "other_side":
                values["second_treasury"] += 7
            rows.append(dict(event=event, values=[values[k] for k in positions]))
        choices = {label: positions.index(label) for label in spec["roles"]}
        score["trials"].append(dict(correct=3, requested=3, wrong=0, unresolved=0, recruitment_checked=True,
                                    tie_withheld=True, incomplete_withheld=True))
        runs.append(dict(engine_pass=True, reference=ref, observations=rows, predictions=choices,
                         reference_sha256=lock["reference"], scenario_sha256=lock["scenario"]))
    return dict(frozen=frozen, score=score, runs=runs)


class EngineTest(unittest.TestCase):
    def test_anonymized_rotated_ownership_with_rejections(self):
        bundle = mock_bundle()
        result = scorecard.verify_engine(bundle)
        self.assertEqual((result["correct"], result["tie_withheld"], result["incomplete_withheld"]), (9, 3, 3))
        self.assertEqual(result["verified_addresses"], 0)
        self.assertFalse(result["release_allowed"])
        for action, reason in [
            (lambda b: b["score"].update(approved=True), "stale_engine_evidence"),
            (lambda b: b["score"].update(passed=False), "inconsistent_engine_result"),
            (lambda b: b["runs"][0].update(scenario_sha256="old"), "changed_scenario"),
            (lambda b: b["runs"][0]["predictions"].update({"first.health": 0}), "changed_prediction"),
            (lambda b: b["runs"][0]["reference"]["order"].reverse(), "changed_reference"),
            (lambda b: b["runs"].pop(), "stale_engine_evidence"),
        ]:
            trial = copy.deepcopy(bundle)
            action(trial)
            with self.assertRaisesRegex(ValueError, reason):
                scorecard.verify_engine(trial)

    def test_ineffective_recruitment_rejected(self):
        trial = mock_bundle()["runs"][0]
        for row in trial["observations"]:
            row["values"][-1] = 2
        with self.assertRaisesRegex(ValueError, "recruitment"):
            wesnoth.judge(trial["observations"], trial["reference"], trial["predictions"])


class CostChecks(unittest.TestCase):
    def test_busy_summary_retries_and_preserves_the_last_good_file(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "live.json"
            soak.write(path, {"frame": 5})
            actual = Path.replace
            attempts = []
            def busy(temp, dest):
                attempts.append(1)
                if len(attempts) < 5:
                    raise PermissionError()
                return actual(temp, dest)
            with patch.object(Path, "replace", busy), patch.object(soak.time, "sleep"):
                soak.write(path, {"frame": 6})
            self.assertEqual(len(attempts), 5)
            with patch.object(Path, "replace", side_effect=PermissionError()), patch.object(soak.time, "sleep"):
                with self.assertRaises(PermissionError):
                    soak.write(path, {"frame": 7})
            self.assertEqual(read(path), {"frame": 6})

    def test_resume_binds_the_binary_budget_and_each_complete_leg(self):
        args = soak.parse(["--long", "0", "--every", "1"])
        plan = [(name, 60, False) for name in soak.PROFILES]
        report = dict(schema="sledgehammer.synthetic-soak/2", recorder_sha256="tool", viewer_sha256=None,
                      limits=dict(recorder_private_mib=384, reserve_mib=1024),
                      plan=dict(short=60, long=0, every=1, mib=64), runs=[])
        row = dict(mode="baseline", duration_s=60, fields_mib=64, monitor="off", audio="disabled")
        earlier = dict(report, status="interrupted", runs=[row])
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "cost.json"
            write(path, earlier)
            output = copy.deepcopy(report)
            original = fingerprint(path)
            soak.recover(path, output, plan, args)
            self.assertEqual(output["runs"], [row])
            self.assertEqual(output["resumed"]["source_sha256"], original)
            self.assertEqual(fingerprint(path), original)
            for changes in (dict(status="running"), dict(status="complete"), dict(recorder_sha256="other"),
                            dict(viewer_sha256="other"), dict(limits={}), dict(plan={}),
                            dict(runs=[dict(row, duration_s=1)]), dict(runs=[dict(row, mode="screens")])):
                soak.write(path, dict(earlier, **changes))
                with self.assertRaises(ValueError):
                    soak.recover(path, report, plan, args)
                self.assertEqual(report["runs"], [])

    def test_capture_and_viewer_have_separate_controls(self):
        rows = []
        for viewer in ("off", "offscreen"):
            for mode in soak.PROFILES:
                p95 = (10 if viewer == "off" else 20) + int(mode == "resident")
                row = dict(mode=mode, monitor=viewer, duration_s=30, fields_mib=8, audio="disabled",
                           missed_samples=0, missed_ticks=0, p95_ms=p95, p99_ms=30, screen_samples=10,
                           monitor_paints=30 if viewer == "offscreen" else 0, peak={}, growth_bytes_per_hour=1)
                if mode not in ("baseline", "screens"):
                    row["recorder"] = dict(profile=mode, trace_sha256="same", replay_page_bytes=8 * soak.MIB,
                                           dropped=0, left_out_bytes=0, sweeps=30, changes=8,
                                           page_bytes_ram=4096, page_bytes_disk=0, p95_sweep_us=4000,
                                           p95_gap_us=1000000, max_gap_ms=1001, checkpoints_ms=[28], save_ms=14)
                rows.append(row)
        report = dict(schema="sledgehammer.synthetic-soak/2", status="complete", viewer_sha256="viewer", runs=rows)
        table = soak.table(report)
        self.assertIn("resident | offscreen | 30 | 21 | 30 | +5.00% | +90.91%", table)
        self.assertIn("unknown", table)
        ordered = {(r["mode"], r["monitor"]): r for r in rows}
        series = [copy.deepcopy(ordered[mode, "offscreen" if enabled else "off"])
                  for mode, enabled in soak.rotated(True)]
        rotation = dict(report, runs=series, rotated=True)
        self.assertIn("+5.00% (+5.00 to +5.00)", soak.table(rotation))
        with self.assertRaisesRegex(ValueError, "incomplete rotation"):
            soak.table(dict(rotation, runs=series[:-1]))
        for row in series[-10:]:
            if "recorder" in row:
                row["recorder"]["trace_sha256"] = "changed"
        with self.assertRaisesRegex(RuntimeError, "differ"):
            soak.table(rotation)
        with self.assertRaisesRegex(ValueError, "unmatched"):
            soak.table(dict(report, runs=rows[:-1]))
        with self.assertRaisesRegex(ValueError, "completed"):
            soak.table(dict(report, status="interrupted"))
        rows[-1]["recorder"]["left_out_bytes"] = 1
        with self.assertRaisesRegex(ValueError, "incomplete"):
            soak.table(report)

    def test_paired_digests_and_unknown_intervals(self):
        base = dict(mode="baseline", duration_s=60, monitor="off", p95_ms=20.0, missed_samples=0)
        records = [base, dict(base, mode="resident", recorder=dict(trace_sha256="a")),
                   dict(base, mode="offloaded", recorder=dict(trace_sha256="a"), p95_ms=21.0)]
        self.assertEqual(soak.summarize(records, 60)[-1]["scheduler_p95_change_pct"], 5)
        records[2]["recorder"]["trace_sha256"] = "b"
        with self.assertRaisesRegex(RuntimeError, "differ"):
            soak.summarize(records, 60)
        self.assertIsNone(soak.quantile([], .95))
        self.assertEqual(soak.quantile(range(1, 101), .95), 95)

    def test_guardrails_before_launch(self):
        self.assertEqual(soak.parse([]).long, 7200)
        self.assertEqual(soak.parse(["--rotate"]).long, 0)
        with self.assertRaises(ValueError):
            soak.run(soak.parse(["--rotate", "--long", "1"]))
        for key in ("--mib", "--reserve-mib", "--every", "--short", "--cap-mib"):
            with self.assertRaises(ValueError):
                soak.run(soak.parse([key, "0"]))

    def test_runs_rotate_order_and_pair_each_monitor_leg(self):
        modes = set(soak.PROFILES)
        rotation = list(soak.rotated(False))
        self.assertEqual(len(rotation), 25)
        for pos in range(5):
            self.assertEqual({name for name, _ in rotation[pos::5]}, modes)
            self.assertFalse(any(on for _, on in rotation))
        pairs = list(soak.rotated(True))
        self.assertEqual(len(pairs), 50)
        for off, on in zip(pairs[::2], pairs[1::2], strict=True):
            self.assertEqual(off[0], on[0])
            self.assertNotEqual(off[1], on[1])
        for mode in modes:
            self.assertEqual({on for name, on in pairs[::2] if name == mode}, {True, False})


if __name__ == "__main__":
    unittest.main()
