"""Repeatable Windows folder-to-consumer test. Only the generated recordings are used."""
import argparse
from collections import Counter
from contextlib import redirect_stdout
import json
from pathlib import Path
import shutil
import sys
import tempfile

import assessment
from acceptance import consumer, invoke
from bridge import HERE, fingerprint, write
from ledger import document, require
from passive import PRIVATE, ROOT, TOOLS, analyze
from review_cache import digest, encode
from timeline import entries
from wallet import record, setup


def layout(seed, version):
    # A stable permutation independent of Python's hash seed, dates and installation paths.
    return sorted(range(8, 120), key=lambda i: digest(encode([seed, version, i])))[:7]


def grade_readings(scanner, rows, discrepancies=None):
    """Use the generator's literal captions as truth. The production OCR parser never grades itself."""
    totals = Counter(frames=0, expected=0, correct=0, wrong=0, missed=0)
    for event, (time, _, passes) in zip(rows, scanner((i * 1000 + 500, None) for i in range(15)), strict=True):
        require(event["t_ms"] == time, "wrong_frame_time")
        expected = {}
        for row in passes[0]:
            if row["text"] == "Buy":
                continue
            name, amount = row["text"].rsplit(" ", 1)
            expected["shop." + name.lower().replace(" ", "_")] = amount
        actual = event["values"]
        totals.update(frames=1, expected=len(expected), missed=len(expected.keys() - actual.keys()))
        for key, value in actual.items():
            totals["correct" if expected.get(key) == value else "wrong"] += 1
        if discrepancies is not None:
            for key in sorted(expected.keys() | actual.keys()):
                if key not in expected or key not in actual or expected[key] != actual[key]:
                    issues = event.get("ocr", {}).get("withheld", {})
                    discrepancies.append(dict(t_ms=time, label=key, expected=expected.get(key),
                                              observed=actual.get(key), reason=issues.get(key, "mismatch")))
    return totals


def make_reviews(root, tools, build, version, seed, windows_ocr):
    slots = layout(seed, version)
    permutation = bytes.fromhex(digest(encode(["vocabulary", seed, version])))
    vocabulary = (("Gold", "Money", "Cash", "Coins", "Currency")[permutation[0] % 5],
                  ("HP", "Health", "Vitality")[permutation[1] % 3])
    reviews, readings = [], Counter()
    for launch in range(1, 5):
        folder = root / f"passive-play-{launch}"
        scanner, _ = record(folder, tools, build, version, launch,
                            layout=slots, separate_health=version == 2, vocabulary=vocabulary,
                            shift=permutation[launch + 1] % 80, indirect=version == 2)
        previous = reviews[0].parent / "learned.json" if reviews else None
        with redirect_stdout(sys.stderr):
            analyze(tools / "sledgehammer-discover.exe", folder, True, previous,
                    scanner=None if windows_ocr else scanner)
        write(folder / "status.json", dict(status="finished"))
        reviews.append(folder / "review")
        errors = []
        readings.update(grade_readings(scanner, entries(reviews[-1] / "timeline.jsonl"), errors))
        write(folder / "reading-differences.json", errors)
    write(root / "readings.json", readings)
    require(not readings["wrong"], "incorrect_numeric_reading")
    return reviews, readings


def trial_reference(build, manifest, seed, expected):
    """Only the fixture evaluator knows these slots. Names refer to supplied type reports."""
    cases = {}
    for phase in ("first", "second", "named", "partial", "anonymous", "contradiction"):
        for target in ("player.gold", "character.health"):
            holdout = phase in ("named", "partial", "anonymous")
            key = phase + "-" + target.split(".")[1]
            cases[key] = dict(target=target, profile=phase if holdout else "named",
                              expected=expected.get(target) if holdout else None)
    return dict(schema="sledgehammer.trial-reference/1", exposure="synthetic",
                nonce=digest(encode([build, seed, "generated"])), build=build,
                wanted_sha256=manifest, cases=cases)


def check(root, tools, fw, fx, seed, windows_ocr=False):
    root.mkdir()
    game = root / "generated install"
    game.mkdir()
    cli = [sys.executable, HERE / "prepare.py", game, "--framework", fw, "--tools", tools,
           "--fablex", fx, "--json"]
    expected_manifest = fingerprint(fw / "data/wanted-ids.json")
    production = fw / "data/addrlib/fablex-ids.json"
    published = fingerprint(production)
    results = []
    for version in (1, 2):
        print(f"Testing generated build {version}", file=sys.stderr, flush=True)
        home = root / f"build-{version}"
        install, base, build = setup(home, tools, version)
        exe = game / "WalletFixture.exe"
        shutil.copyfile(install / exe.name, exe)
        planned = {"player.gold": 0}
        if version == 2:
            planned["character.health"] = 2
        # Only the scorer knows the generated layout. No answers or labels are passed to prepare.
        offsets = {k: 4 * layout(seed, version)[i] for k, i in planned.items()}
        expected = {k: (base + offset if version == 1 else
                        dict(root=base + 0x20, steps=[0x28], offset=offset, type="i32"))
                    for k, offset in offsets.items()}
        reference = trial_reference(build, expected_manifest, seed, expected)
        plan = assessment.freeze(reference)
        write(home / "plan.json", plan)
        observed = dict(schema="sledgehammer.trial-observations/1", plan_sha256=assessment.stamp(plan),
                        build=build, wanted_sha256=expected_manifest, manual_actions=0, choices={}, prepared_sha256={})
        reviews, readings = make_reviews(home, tools, build, version, seed, windows_ocr)
        for stage, name in (("menu", "ShopInventory"), ("idle", "ResidentClock"),
                            ("masked-menu", "#1001"), ("masked-idle", "#1002")):
            write(home / f"{stage}.json", dict(schema="sledgehammer.frozen-types/1", build=build,
                                               copied_by="data", types=[dict(name=name, size=8, objects=0)]))

        def run(name, inputs, *, workspace="sequential", blocked=False, root_input=False, stages=(), mask=()):
            args = [*cli, "--workspace", root / workspace]
            for stage in stages:
                path = "masked-" + stage if stage in mask else stage
                args.extend([f"--{stage}", home / f"{path}.json"])
            for i in inputs:
                args.extend(["--review", reviews[i - 1]])
            if root_input:
                args.extend(["--recordings", home])
            actual = invoke(args, home / f"{name}.log", codes=(2,) if blocked else (0,), as_json=True)
            write(home / f"{name}.json", actual)
            require(actual["build"] == build and actual["wanted_sha256"] == expected_manifest
                    and len(actual["requests"]) == 24 and actual["requested_systems"] == 26
                    and actual["verified"] == 0 and not actual["release_allowed"] and not actual["recording"],
                    "wrong_scope_or_build")
            if blocked:
                require(actual["status"] == "blocked" and "table" not in actual
                        and actual["review_rejections"], "missing_input_not_withheld")
                return actual
            require(actual["checks"]["validated"] and not actual["checks"]["passed"]
                    and actual["checks"]["canary"] == "not_supplied"
                    and actual["required"] == 6, "incorrect_release_check")
            return actual

        def report_choices(stage, result, offsets):
            # Capture the actual current result before the next stage can invalidate it.
            actual, source = assessment.prepared(plan, Path(result["workspace"]))
            require(actual == offsets, "inconsistent_scoring_input")
            for key, item in plan["cases"].items():
                if key.startswith(stage + "-"):
                    observed["choices"][key] = actual.get(item["target"])
                    observed["prepared_sha256"][key] = source

        def empty(result, launches, stage=None):
            require(result["status"] == "empty" and result["launches"] == launches
                    and not result["ids"] and "table" not in result and result["covered"] == 0,
                    "unexpected_private_read")
            if stage:
                report_choices(stage, result, {})

        def candidate(result, stage=None):
            require(result["injected"] is not windows_ocr and result["status"] == "private" and result["launches"] == 3
                    and result["covered"] == len(result["ids"]),
                    "incorrect_private_roles")
            path = Path(result["workspace"]) / result["table"]
            table = document(path)
            values = {k: int(str(v), 0) for k, v in table["builds"][build]["offsets"].items()}
            if version == 1:
                got = values
                require(not result["supporting_ids"], "unexpected_field_dependency")
            else:
                # The second recording stores its values behind a relocating object.
                # Score the root, intermediate pointer, field and type separately from the reader.
                got = {}
                support = set()
                for role in result["ids"]:
                    root_id = role + "_root"
                    hop = root_id + "_way_1"
                    support.update((root_id, hop))
                    require(table["ids"][root_id]["kind"] == "data"
                            and table["ids"][hop]["field"]["type"] == "ptr", "invalid_support")
                    got[role] = dict(root=values[root_id], steps=[values[hop]], offset=values[role],
                                     type=table["ids"][role]["field"]["type"])
                require(support == set(result["supporting_ids"]) and set(values) == support | set(got)
                        and not table["gameplay"].get("items"), "unexpected_field_dependency")
            require(result["table_sha256"] == fingerprint(path), "incorrect_table_digest")
            if stage:
                report_choices(stage, result, got)
            return result["table_sha256"], result["evidence_sha256"]

        empty(run("files", []), 0)
        menu = run("menu-only", [], stages=("menu",))
        idle = run("both-stages", [], stages=("idle",))
        empty(menu, 0)
        empty(idle, 0)
        require(menu["types"] == 1 and idle["types"] == idle["distinct_snapshots"] == 2,
                "snapshot_inventory_mismatch")
        empty(run("first", [1]), 1, "first")
        empty(run("second", [2]), 2, "second")
        third = run("third", [3])
        baseline = candidate(third, "named")
        isolated = home / "consumer"
        isolated.mkdir()
        held = consumer(isolated, fx, exe, Path(third["workspace"]) / third["table"],
                        document(fw / "data/wanted-ids.json"), dict(build=build, events={}))
        require(held["covered_requests"] == third["covered"] and not held["verified_requests"]
                and held["table_ids"] == len(third["ids"]) + len(third["supporting_ids"])
                and not held["release_allowed"] and held["negative_tests"]["stale_canary"] == "rejected",
                "incorrect_merged_coverage")
        again = run("repeat", [1, 1, 2, 3])
        require(again["added"] == 0 and candidate(again) == baseline, "replay_changed_table")
        reverse = run("reverse", [3, 2, 1], workspace="reverse", stages=("idle", "menu"))
        require(candidate(reverse) == baseline, "import_order_changed_result")
        for profile, mask in (("partial", ("idle",)), ("anonymous", ("menu", "idle"))):
            changed = run(profile, [2, 1, 3], workspace=profile, stages=("menu", "idle"), mask=mask)
            require(candidate(changed, profile) == baseline, "type_labels_changed_observed_route")
        # Exercise an interrupted recording by moving only this fixture's receipt.
        receipt = reviews[1] / "analysis.json"
        missing = receipt.with_suffix(".held")
        receipt.rename(missing)
        try:
            run("unavailable", [], blocked=True)
        finally:
            missing.rename(receipt)
        require(candidate(run("recovered", [])) == baseline, "recovery_changed_table")
        empty(run("contradiction", [], root_input=True), 4, "contradiction")
        empty(run("omitted", [1, 2, 3]), 4)
        write(home / "observed.json", observed)
        predictions = assessment.submit(document(home / "plan.json"), document(home / "observed.json"))
        write(home / "submission.json", predictions)
        judged = assessment.score(document(home / "plan.json"), document(home / "submission.json"),
                                  reference, assessment.stamp(predictions))
        write(home / "assessment.json", judged)
        require(not judged["errors"], "unexpected_trial_result")
        results.append(dict(version=version, build=build, private_reads=sorted(expected), snapshots=2,
                            storage="direct" if version == 1 else "relocating_object", readings=readings,
                            table_sha256=baseline[0], evidence_sha256=baseline[1],
                            merged_table_sha256=held["table_sha256"], stale_canary="rejected",
                            order_independent=True, restored=True, contradiction_withdrawn=True,
                            assessment=judged["counts"], submission_sha256=judged["submission_sha256"],
                            manual_answers=judged["manual_actions"], release_allowed=False))
    require(results[0]["build"] != results[1]["build"] and fingerprint(production) == published
            and fingerprint(fw / "data/wanted-ids.json") == expected_manifest, "changed_input_or_missing_patch")
    report = dict(schema="sledgehammer.deterministic-preparation/1", seed=seed, builds=results,
                  scope="synthetic, Windows OCR" if windows_ocr else "synthetic, injected OCR",
                  manifest_sha256=expected_manifest,
                  discovery_sha256=fingerprint(tools / "sledgehammer-discover.exe"),
                  renderer_sha256=fingerprint(HERE / "render.ps1"),
                  reader_sha256=fingerprint(HERE / "ocr.ps1") if windows_ocr else None,
                  fixture_sha256=fingerprint(tools / "examples/hud_fixture.exe"),
                  validator_sha256=fingerprint(fx), verified=0, release_allowed=False)
    write(root / "score.json", report)
    return report


def repeat(output, tools, fw, fx, seed, count, windows_ocr=False):
    """Start every repetition cold. Compare the complete deterministic report including ledger digests."""
    baseline = None
    for i in range(count):
        print(f"Repetition {i + 1}/{count}", file=sys.stderr, flush=True)
        folder = output / ("trial" if i == 0 else f"trial-{i + 1}")
        report = check(folder, tools, fw, fx, seed, windows_ocr)
        current = fingerprint(folder / "score.json")
        require(baseline is None or baseline == current, "repetitions_differ")
        baseline = current
    return dict(report, repetitions=count, score_sha256=baseline)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tools", type=Path, default=TOOLS)
    parser.add_argument("--framework", type=Path, default=ROOT.parent / "fable-ext")
    parser.add_argument("--fablex", type=Path)
    parser.add_argument("--seed", type=int, default=270)
    parser.add_argument("--repeat", type=int, default=1, help="compare byte-identical scores from fresh workspaces")
    parser.add_argument("--windows-ocr", action="store_true", help="read the rendered images with Windows OCR")
    options = parser.parse_args()
    if options.repeat < 1:
        parser.error("--repeat must be positive")
    PRIVATE.mkdir(exist_ok=True)
    output = Path(tempfile.mkdtemp(dir=PRIVATE, prefix="repeat-"))
    print(output, file=sys.stderr, flush=True)
    score = repeat(output, options.tools.resolve(), options.framework.resolve(),
                   (options.fablex or options.framework / "target/release/fablex.exe").resolve(),
                   options.seed, options.repeat, options.windows_ocr)
    write(output / "comparison.json", score)
    print(json.dumps(score, sort_keys=True))
