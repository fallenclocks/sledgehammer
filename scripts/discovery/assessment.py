"""Freeze a local evaluation before discovery, bind predictions and score them separately."""
import argparse
from collections import Counter
import json
from pathlib import Path
import re

from bridge import fingerprint, write
from ledger import HEX, document, private_reads, require
from prepare_status import writer
from review_cache import digest, encode

ROLES = {"player", "player.gold", "character.health", "game.save_game", "game.load_game", "game.world_loaded"}
PROFILES = {"named", "fields_only", "partial", "anonymous", "unknown"}
OUTCOMES = ("correct", "wrong", "withheld", "missed")


def stamp(value):
    return digest(encode(value))


def location(number):
    if isinstance(number, dict):
        return (set(number) == {"root", "steps", "offset", "type"}
                and isinstance(number["type"], str) and number["type"] in
                {"i8", "u8", "i16", "u16", "i32", "u32", "i64", "u64", "f32", "f64"}
                and isinstance(number["steps"], list)
                and all(type(n) is int and 0 <= n < 2**32
                        for n in [number["root"], number["offset"], *number["steps"]]))
    return number is None or type(number) is int and 0 <= number < 2**64


def freeze(reference):
    """The evaluator retains the reference. Only the plan and its fingerprint go to discovery."""
    require(reference["schema"] == "sledgehammer.trial-reference/1"
            and reference["exposure"] in ("synthetic", "familiar", "unseen_reported")
            and HEX.fullmatch(reference["build"]) and HEX.fullmatch(reference["wanted_sha256"])
            and HEX.fullmatch(reference["nonce"]), "invalid_reference")
    cases = reference["cases"]
    require(isinstance(cases, dict) and 0 < len(cases) <= 4096, "invalid_case_count")
    public = {}
    for key, item in sorted(cases.items()):
        require(re.fullmatch("[a-z0-9_-]{1,48}", key) and item["target"] in ROLES
                and item["profile"] in PROFILES and location(item["expected"]), "invalid_case")
        public[key] = dict(target=item["target"], profile=item["profile"])
    return dict(schema="sledgehammer.trial-plan/1", exposure=reference["exposure"],
                build=reference["build"], wanted_sha256=reference["wanted_sha256"],
                cases=public, reference_sha256=stamp(reference))


def prepared(plan, workspace):
    """Read only a completed, current preparation. Never turn a failed job into correct abstentions."""
    folder = workspace.resolve(strict=True)
    with writer(folder):
        active = document(folder / "current.json")
        build = plan["build"]
        require(plan["schema"] == "sledgehammer.trial-plan/1" and HEX.fullmatch(build)
                and active["schema"] == "sledgehammer.preparation/1"
                and active["status"] in ("private", "empty") and active["checks"]["validated"] is True
                and active["build"] == build and active["wanted_sha256"] == plan["wanted_sha256"]
                and active["verified"] == 0 and active["release_allowed"] is False
                and (plan["exposure"] == "synthetic" or not active["injected"]), "unusable_preparation")
        require(re.fullmatch(build + "/[a-f0-9]{20}", active["reports"]), "unsafe_report_path")
        base = folder / build
        reports = folder / active["reports"]
        snapshot, log = base / "evidence.json", base / "observations.jsonl"
        table, check = reports / "ids.json", reports / "readiness.json"
        require(all(p.resolve() == p for p in (snapshot, log, table, check)), "unsafe_report_path")
        evidence = document(snapshot)
        require(evidence["schema"] == "sledgehammer.review-ledger/1" and evidence["build"] == build
                and evidence["wanted_sha256"] == plan["wanted_sha256"] and not evidence["summary"]["blocked"]
                and evidence["observations_sha256"] == fingerprint(log)
                and active["evidence_sha256"] == fingerprint(snapshot), "stale_preparation")
        ready = document(check)
        table_sha = fingerprint(table)
        require(ready["schema"] == "fablex.addrlib-readiness/1" and ready["scope"] == "exact_exe"
                and ready["known_build"] is True and ready["exe_sha256"] == build
                and ready["table_digest"] == "sha256:" + table_sha
                and ready["passed"] is active["checks"]["passed"], "stale_validation")
        data = document(table)
        reads = private_reads(data, build, evidence["decisions"])
        require(sorted(reads) == active["ids"] and sorted(set(data["ids"]) - set(reads)) == active["supporting_ids"]
                and bool(reads) == (active["status"] == "private")
                and all(item["target"] in active["requests"] for item in plan["cases"].values()),
                "inconsistent_preparation")
        if reads:
            require(active["table"] == active["reports"] + "/ids.json" and active["table_sha256"] == table_sha,
                    "stale_table")
        else:
            require("table" not in active, "unexpected_table")
        source = stamp(dict(build=build, wanted=active["wanted_sha256"], evidence=active["evidence_sha256"],
                            snapshots=active["snapshots"], table=table_sha, validator=active["checks"]["validator_sha256"],
                            discovery=active["discovery_sha256"], packs=active["pack_sha256"]))
        return reads, source


def collect(plan, workspace, manual_actions):
    """For one trial condition, collect each target directly from the validated output."""
    cases = plan["cases"]
    require(len({c["profile"] for c in cases.values()}) == 1
            and len({c["target"] for c in cases.values()}) == len(cases), "one_condition_per_workspace")
    reads, source = prepared(plan, workspace)
    observed = dict(schema="sledgehammer.trial-observations/1", plan_sha256=stamp(plan),
                    build=plan["build"], wanted_sha256=plan["wanted_sha256"], manual_actions=manual_actions,
                    choices={k: reads.get(item["target"]) for k, item in cases.items()},
                    prepared_sha256=dict.fromkeys(cases, source))
    submit(plan, observed)
    return observed


def submit(plan, observed):
    """Require a recorded decision for every case, including explicit abstentions."""
    require(plan["schema"] == "sledgehammer.trial-plan/1"
            and observed["schema"] == "sledgehammer.trial-observations/1"
            and set(observed) - {"prepared_sha256"} ==
            {"schema", "plan_sha256", "build", "wanted_sha256", "manual_actions", "choices"}
            and observed["plan_sha256"] == stamp(plan) and observed["build"] == plan["build"]
            and observed["wanted_sha256"] == plan["wanted_sha256"], "different_trial")
    choices = observed["choices"]
    require(isinstance(choices, dict) and set(choices) == set(plan["cases"])
            and all(location(n) for n in choices.values()), "incomplete_predictions")
    actions = observed["manual_actions"]
    require(type(actions) is int and actions >= 0, "invalid_manual_actions")
    sent = dict(schema="sledgehammer.trial-submission/1", plan_sha256=stamp(plan),
                observations_sha256=stamp(observed), manual_actions=actions, choices=dict(choices))
    if "prepared_sha256" in observed:
        sources = observed["prepared_sha256"]
        require(isinstance(sources, dict) and set(sources) == set(choices)
                and all(isinstance(x, str) and HEX.fullmatch(x) for x in sources.values()), "incomplete_sources")
        sent["prepared_sha256"] = dict(sources)
    return sent


def score(plan, submission, reference, receipt):
    """A receipt detects changes. It cannot establish who held the reference or when."""
    require(freeze(reference) == plan and submission["schema"] == "sledgehammer.trial-submission/1"
            and stamp(submission) == receipt, "changed_trial")
    observed = dict(schema="sledgehammer.trial-observations/1", plan_sha256=submission["plan_sha256"],
                    build=plan["build"], wanted_sha256=plan["wanted_sha256"],
                    manual_actions=submission["manual_actions"], choices=submission["choices"])
    if "prepared_sha256" in submission:
        observed["prepared_sha256"] = submission["prepared_sha256"]
    require(submit(plan, observed) == submission, "changed_predictions")
    total = Counter(dict.fromkeys(OUTCOMES, 0))
    groups = {}
    errors = {}
    for key, item in sorted(reference["cases"].items()):
        actual = submission["choices"][key]
        expected = item["expected"]
        if actual is None:
            result = "withheld" if expected is None else "missed"
        else:
            result = "correct" if actual == expected else "wrong"
        total[result] += 1
        groups.setdefault(item["profile"], Counter())[result] += 1
        if result in ("wrong", "missed"):
            errors[key] = result
    return dict(schema="sledgehammer.trial-score/1", exposure=plan["exposure"],
                plan_sha256=stamp(plan), submission_sha256=receipt, counts=dict(total),
                profiles=groups, errors=errors, manual_actions=submission["manual_actions"],
                independence_verified=False, release_allowed=False)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="step", required=True)
    for step, files in (("freeze", ["reference"]), ("collect", ["plan", "workspace"]), ("submit", ["plan", "observed"]),
                        ("score", ["plan", "submission", "reference"])):
        command = sub.add_parser(step)
        for name in files:
            command.add_argument("--" + name, type=Path, required=True)
        if step == "score":
            command.add_argument("--receipt", required=True, help="fingerprint kept when predictions were submitted")
        if step == "collect":
            command.add_argument("--manual-actions", type=int, required=True, help="measured interventions in this run")
        command.add_argument("--out", type=Path, required=True, help="new private JSON file")
    args = parser.parse_args()
    if args.step == "freeze":
        result = freeze(document(args.reference))
    elif args.step == "collect":
        result = collect(document(args.plan), args.workspace, args.manual_actions)
    elif args.step == "submit":
        result = submit(document(args.plan), document(args.observed))
    else:
        result = score(document(args.plan), document(args.submission), document(args.reference), args.receipt)
    write(args.out, result)
    print(json.dumps(dict(step=args.step, sha256=stamp(result), counts=result.get("counts"))))


if __name__ == "__main__":
    main()
