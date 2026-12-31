"""Make a private, build-local scorecard from existing reports. This never starts a game."""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import tempfile

from bridge import HERE, fingerprint, write
from knowledge import compare_reports, counts, load
from ledger import code_for, document, inspect, require
from reconstruction import inventory
from timeline import ReadingCoverage, entries

TYPES = ("program", "data", "menu", "idle", "snapshot")


def play(review, build):
    """Validate original inputs. No wanted manifest is guessed from the title."""
    folder = review.parent
    with tempfile.TemporaryFile(mode="w+", encoding="utf-8") as scratch:
        source = inspect(review, build, {"values": {}, "things": {}}, scratch)
    session = document(folder / "session.json")
    labels = source["labels"]
    scenes = Counter()
    uncertain = observations = 0
    coverage = ReadingCoverage()
    for row in entries(review / "timeline.jsonl"):
        scenes[row["scene"]] += 1
        uncertain += len(row["uncertain"])
        coverage.add(row)
        if source["from_ms"] <= row["t_ms"] <= source["until_ms"]:
            observations += len(row["values"])
    profile = {}
    if (folder / "capture.json").is_file():
        capture = document(folder / "capture.json")
        if capture["schema"] == "sledgehammer.capture/1":
            profile = {k: capture.get(k) for k in ("marks", "duplicates", "blank", "unavailable", "low_memory",
                                                   "missed_heartbeats")}
    checkpoint = source["until_ms"]
    return dict(status="reviewed", source=source["session_sha256"], launch=source["start"],
                frames=source["frames"], scenes=dict(scenes), readings=observations, ocr=coverage.summary(source["frames"]),
                uncertain=uncertain, labels=len(labels), screens_only=source["screens_only"],
                learned=len(source["values"]), candidate_counts=sorted(v["places"] for v in source["values"].values()),
                unique_held=sum(r["held"] and r["places"] == r["routes"] == 1 for r in labels),
                routes=sum(r["routes"] for r in labels), gaps=source["gaps"], capture=profile,
                recorded_ms=session["ms"], warmup_ms=source["from_ms"],
                uncheckpointed_ms=session["ms"]-checkpoint,
                usable_ms=checkpoint-source["from_ms"], sweeps=session.get("looks"),
                sweep_mean_ms=session.get("every_ms"), omitted_bytes=session.get("left_out"),
                changes=session.get("changes"), dropped=session.get("dropped"),
                verified_roles=0, false_acceptances=None, owner_actions=None, frame_time_ms=None)


def summarize(out, reports, reviews, exposure, *, withheld=()):
    builds = {r["build"] for r in reports.values()}
    if not builds and reviews:
        builds.add(document(reviews[0].parent / "session.json").get("build"))
    require(len(builds) == 1 and all(builds), "expected_one_build")
    build = next(iter(builds))
    audit = inventory(out, reports, gaps={s: "withheld" for s in withheld}, expected_build=build)
    stages = {}
    for stage in TYPES:
        stages[stage] = dict(audit["stages"][stage])
        if stage in reports and stages[stage]["status"] == "observed":
            stages[stage]["counts"] = counts(reports[stage])
    compare = {}
    if "data" in reports:
        for stage in ("menu", "idle", "snapshot"):
            if stage in reports and stages[stage]["status"] == "observed":
                diff = compare_reports(reports[stage], reports["data"])
                compare[stage] = dict(shared_names=diff["shared"], additional_names=len(diff["added"]),
                                      new_field_names=len(diff["new_field_names"]),
                                      comparable_types=diff["comparable_types"],
                                      changed_fields_in_types=len(diff["field_changes"]))
    launches, omitted = {}, Counter()
    for review in reviews:
        try:
            result = play(review, build)
            start = result.pop("launch")
            if start in launches:
                require(result["source"] == launches[start]["source"], "conflicting_launch")
                omitted["duplicate_launch"] += 1
                continue
            launches[start] = result
        except (OSError, ValueError, KeyError, TypeError, IndexError, AttributeError) as why:
            omitted[code_for(why)] += 1
    return dict(schema="sledgehammer.stage-scorecard/1", exposure=exposure, build=build, stages=stages,
                relative_to_data=compare, plays=list(launches.values()), excluded=dict(omitted),
                possible_records=None, unverified_suggestions=audit["aliases"], verified_roles=0,
                adjudicated_calls=0, requested_roles=None, approvals=0, release_allowed=False)


def markdown(report):
    lines = ["# Offline evidence by stage", "", f"Prior exposure is {report['exposure']}. "
             "Each row describes its own source. Counts may overlap. The total population is unknown.",
             "", "| Source | Status | Classes | Named | Fields | Named | Sure named locations |",
             "|---|---|---:|---:|---:|---:|---:|"]
    for stage, entry in report["stages"].items():
        counts_by_type = entry.get("counts", {})
        amounts = [f"{counts_by_type[name]:,}" if name in counts_by_type else "unknown"
                   for name in ("types", "named_types", "fields", "named_fields", "named_sure_fields")]
        lines.append(f"| {stage} | {entry['status']} | " + " | ".join(amounts) + " |")
    lines += ["", f"{report['unverified_suggestions']} role suggestions remain unverified. "
              "No name, role or address is approved by this report.", "", "## Recording coverage", ""]
    for i, row in enumerate(report["plays"], 1):
        lines.append(f"- Recording {i} lasted {row['recorded_ms']/1000:.1f} s. "
                     f"It contains {row['frames']} pictures, {row['readings']} candidate readings, "
                     f"{row['uncertain']} uncertain readings and {row['unique_held']} unique matches across starts.")
        if not row["screens_only"]:
            lines.append(f"  The memory comparison covers {row['usable_ms']/1000:.1f} s after "
                         f"{row['warmup_ms']/1000:.1f} s of warm-up. The final {row['uncheckpointed_ms']} ms "
                         f"are outside the checkpoint. {row['changes']:,} changes were kept and "
                         f"{row['dropped']:,} omitted. Candidate locations per learned label were "
                         f"{row['candidate_counts']}.")
        if row["capture"].get("low_memory"):
            lines.append("  Recording stopped early under memory pressure.")
        if coverage := row.get("ocr"):
            lines.append(f'  Of the saved pictures, {coverage["no_text"]} had no recognized text and '
                         f'{coverage["digits_on_both"]} contained digits at both scales.')
            if coverage["withheld"]:
                reasons = ", ".join(f"{n} {key.replace('_', ' ')}" for key, n in sorted(coverage["withheld"].items()))
                lines.append(f"  Withheld readings include {reasons}.")
        if row["scenes"].get("unknown"):
            lines.append(f"  Scene unknown for {row['scenes']['unknown']} pictures.")
    if not report["plays"]:
        lines.append("No eligible ordinary-play review was supplied.")
    if report["excluded"]:
        lines.append(f"\nExcluded reviews by reason are {report['excluded']}.")
    return "\n".join(lines) + "\n"


def engine_bundle(folder):
    """Keep the numeric observations, without the user folders, engine logs or game files."""
    import wesnoth
    score, frozen = (document(folder / f"{name}.json") for name in ("score", "frozen"))
    require(len(frozen["sealed"]) == document(wesnoth.PROTOCOL)["launches"], "stale_engine_evidence")
    rows = []
    for index in range(len(frozen["sealed"])):
        trial = folder / f"trial-{index + 1}"
        observations = document(trial / "observations.json")
        log = trial / "engine.log"
        require(log.stat().st_size <= 64 << 20, "oversize_engine_log")
        # The runner only writes score.json after all engine processes exited successfully.
        matched = wesnoth.parse(log.read_text(encoding="utf-8", errors="replace")) == observations
        rows.append(dict(reference=document(trial / "reference.json"),
                         reference_sha256=fingerprint(trial / "reference.json"),
                         scenario_sha256=fingerprint(trial / "data/data/add-ons/sledgehammer_owner/_main.cfg"),
                         observations=observations, predictions=document(trial / "predictions.json"),
                         engine_pass=matched))
    return dict(score=score, frozen=frozen, runs=rows)


def text_fingerprints(text):
    """The headless runner writes UTF-8 text using the host's native line endings."""
    return {hashlib.sha256(text.replace("\n", nl).encode()).hexdigest() for nl in ("\n", "\r\n")}


def verify_engine(bundle):
    """Recheck a numeric Wesnoth bundle offline, including the scenario and reference commitments."""
    import wesnoth
    spec = document(wesnoth.PROTOCOL)
    score, frozen = bundle["score"], bundle["frozen"]
    require(score["schema"] == "sledgehammer.wesnoth-rehearsal/1"
            and all(frozen[k] == score[k] for k in ("schema", "scope", "version", "exposure", "addresses",
                                                   "excluded", "approved"))
            and score["scope"] == spec["scope"] and score["exposure"] == spec["exposure"]
            and score["excluded"] == spec["absent_evidence"] and score["addresses"] == 0
            and not frozen["trials"] and score["protocol"] == frozen["protocol"] == fingerprint(wesnoth.PROTOCOL)
            and score["detector"] == frozen["detector"] == fingerprint(Path(wesnoth.__file__))
            and score["binary"] == frozen["binary"] and score["approved"] is False
            and len(bundle["runs"]) == len(frozen["sealed"]) == len(score["trials"]) == spec["launches"],
            "stale_engine_evidence")
    total = Counter()
    seen = set()
    for i, (row, lock, tally) in enumerate(zip(bundle["runs"], frozen["sealed"], score["trials"], strict=True)):
        ref, observations = row["reference"], row["observations"]
        expected = json.dumps(ref, indent=2, sort_keys=True)
        require(row["engine_pass"] is True and lock["reference"] not in seen
                and row["reference_sha256"] == lock["reference"] in text_fingerprints(expected)
                and sorted(ref["order"]) == sorted(wesnoth.SIGNALS), "changed_reference")
        seen.add(lock["reference"])
        events, scenario = wesnoth.scenario(i, ref["order"])
        require(row["scenario_sha256"] == lock["scenario"] in text_fingerprints(scenario)
                and ref["events"] == events, "changed_scenario")
        prediction = wesnoth.infer(spec, observations)
        require(prediction == row["predictions"] and all(type(n) is int or n is None
                for n in row["predictions"].values()), "changed_prediction")
        result = wesnoth.judge(observations, ref, prediction)
        tie = [dict(event=r["event"], values=[*r["values"], r["values"][ref["order"].index("side.treasury")]])
               for r in observations]
        result["tie_withheld"] = wesnoth.infer(dict(spec, channels=spec["channels"]+1), tie)["side.treasury"] is None
        result["incomplete_withheld"] = all(v is None for v in wesnoth.infer(spec, observations[:-1]).values())
        require(result == tally, "inconsistent_engine_score")
        total.update(result)
    passed = all(t["wrong"] == t["unresolved"] == 0 and t["tie_withheld"]
                 and t["incomplete_withheld"] for t in score["trials"])
    require(score["passed"] is passed, "inconsistent_engine_result")
    return dict(schema="sledgehammer.rechecked-ownership/1", exposure=spec["exposure"], scope=spec["scope"],
                version=score["version"], passed=passed, excluded=score["excluded"],
                launches=len(bundle["runs"]), **total, verified_addresses=0, release_allowed=False)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for stage in TYPES:
        parser.add_argument("--" + stage, type=Path)
    parser.add_argument("--review", type=Path, action="append", default=[])
    parser.add_argument("--withheld", choices=TYPES, action="append", default=[])
    parser.add_argument("--exposure", choices=("familiar", "unknown"), default="unknown")
    parser.add_argument("--wesnoth", type=Path, help="recheck a local rehearsal folder or exported engine bundle")
    args = parser.parse_args()
    if args.wesnoth:
        source = engine_bundle(args.wesnoth) if args.wesnoth.is_dir() else document(args.wesnoth)
        checked = verify_engine(source)
        print(json.dumps(checked))
        raise SystemExit(int(not checked["passed"]))
    else:
        private = HERE.parents[1] / ".sledgehammer-local"
        private.mkdir(exist_ok=True)
        root = Path(tempfile.mkdtemp(prefix="evidence-stages-", dir=private))
        report = summarize(root, {s: load(getattr(args, s)) for s in TYPES if getattr(args, s)},
                           args.review, args.exposure, withheld=args.withheld)
        write(root / "score.json", report)
        (root / "score.md").write_text(markdown(report), encoding="utf-8")
        print(root / "score.md")
        raise SystemExit(int(any(key != "duplicate_launch" for key in report["excluded"])))
