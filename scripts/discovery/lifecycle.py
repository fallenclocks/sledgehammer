"""Compare simulated outcomes against synthetic leaf traces. This never attests a goal."""
import argparse
from collections import Counter, defaultdict
import json
from pathlib import Path
import shutil
import subprocess
import tempfile

from bridge import HERE, fingerprint, read, write
from passive import PRIVATE, TOOLS
from reconstruction import event_lead
from review_cache import digest, encode

PROTOCOL = HERE / "trials.json"
COHORTS = ("positive", "matched_negative", "confounder")


def check(condition, reason):
    if not condition:
        raise ValueError(reason)


def labels(markers, rule):
    """Outcomes are fixed from the simulator before opening any discovery report."""
    by_action = {a: role for role in COHORTS for a in rule[role]}
    check(len(by_action) == sum(len(rule[role]) for role in COHORTS), "overlapping cohorts")
    selected = []
    seen, launches = set(), {}
    for row in markers:
        name = row["outcome"]
        if name not in by_action:
            continue
        moment = (row["launch"], row["t_ms"])
        check(moment not in seen, "conflicting outcome labels")
        check(launches.setdefault(row["trace"], row["launch"]) == row["launch"], "reused recording")
        seen.add(moment)
        observed = row["durable"] if rule["id"] == "game.save_game" else (
            row["state_returned"] if rule["id"] == "game.load_game" else row["usable"])
        check(type(observed) is bool and observed == (by_action[name] == "positive"),
              "independent marker contradicts outcome")
        selected.append(dict(trace=row["trace"], t_ms=row["t_ms"], role=by_action[name],
                             cohort=name, source="independent_marker"))
    check(len(set(launches.values())) == len(launches), "a launch cannot vote twice")
    return selected


def compare_events(events, markers, rule, function, criteria):
    """Score exact synthetic calls separately. A sampled window cannot count invocations."""
    by_time = {(r["trace"], r["t_ms"]): r for r in labels(markers, rule)}
    tally = Counter()
    starts = defaultdict(list)
    for item in by_time.values():
        starts[item["trace"]].append(item["t_ms"])
    for times in starts.values():
        times.sort()
        check(all(b - a >= criteria["after_ms"] for a, b in zip(times, times[1:])),
              "overlapping outcome windows")
    launches = {}
    refs = []
    for marker in markers:
        entry = by_time.get((marker["trace"], marker["t_ms"]))
        if entry is None:
            continue
        launch, start = marker["launch"], marker["t_ms"]
        calls = [e for e in events if e["launch"] == launch and e["function"] == function
                 and start <= e["t_ms"] < start + criteria["after_ms"]]
        positive = entry["role"] == "positive"
        launches.setdefault(entry["cohort"], set()).add(launch)
        tally[entry["role"]] += 1
        tally["missed"] += int(positive and not calls)
        tally["false"] += int(not positive and bool(calls))
        tally["duplicates"] += max(0, len(calls)-1)
        if marker["outcome"] == "usable_restored":
            prior = [r for r in markers if r["launch"] == launch and r["state_returned"] and r["t_ms"] < start]
            tally["ordering"] += int(not marker["restored_before"] or len(prior) != 1)
        refs.append(dict(id=f'{launch}/{start}', expected=positive, observed=len(calls)))
    gaps = [a for k in COHORTS for a in rule[k] if len(launches.get(a, set())) < criteria["min_per_role"]]
    complete = set.intersection(*(launches.get(a, set()) for k in COHORTS for a in rule[k]))
    if len(complete) < criteria["min_per_role"]:
        gaps.append("matched_launches")
    return dict(counts=dict(tally), missing_cohorts=gaps, observations=refs,
                supported=not gaps and not any(tally[k] for k in ("missed", "false", "duplicates", "ordering")))


def generate(home, tools, version, split):
    folder = home / split
    subprocess.run([tools / "examples/lifecycle_fixture.exe", folder, str(version), split],
                   check=True, timeout=60)
    events = read(folder / "events.json")
    outcomes = read(folder / "scoring/outcomes.json")
    return events["build"], events["events"], outcomes


def tool(binary, root, action, folder, plan):
    path = root / f"{action}-input.json"
    write(path, plan)
    result = subprocess.run([binary, action, "--recordings", folder, "--plan", path],
                            capture_output=True, timeout=120)
    if result.returncode:
        (root / f"{action}.log").write_bytes(result.stderr)
        raise RuntimeError(f"{action} failed. See {root}")
    response = json.loads(result.stdout)
    write(root / f"{action}.json", response)
    return response


def choose_rival(events, markers, rule, candidate, criteria):
    # A rival must actually occur alongside the trigger. Never use the hidden answer file.
    candidates = Counter()
    for mark in markers:
        if mark["outcome"] not in rule["positive"]:
            continue
        candidates.update({e["function"] for e in events if e["function"] != candidate
                           and e["launch"] == mark["launch"]
                           and mark["t_ms"] <= e["t_ms"] < mark["t_ms"] + criteria["after_ms"]})
    return min(candidates, key=lambda k: (-candidates[k], k), default=None)


def simulate(home, tools, version, revision):
    home.mkdir()
    check(bool(revision.strip()), "a project revision is required")
    rules = read(PROTOCOL)
    write(home / "protocol.json", rules)
    binary = tools / "sledgehammer-discover.exe"
    build, events, outcomes = generate(home, tools, version, "train")
    locked, reports = {}, {}
    criteria = rules["criteria"]
    train = home / "train/traces"
    for rule in rules["roles"]:
        role = rule["id"]
        root = home / role
        root.mkdir()
        moments = labels(outcomes, rule)
        plan = dict(schema=1, exe_sha256=build, train=sorted({m["trace"] for m in moments}),
                    labels=moments, criteria=criteria)
        ranking = tool(binary, root, "differential", train, plan)
        choices = ranking["candidates"]
        reports[role] = dict(status="unresolved", reason="missing_or_tied_training_evidence")
        if len(choices) != 1:
            continue
        target = choices[0]["rva"]
        rival = choose_rival(events, outcomes, rule, target, criteria)
        if rival is None:
            continue
        prediction = dict(training=plan, candidate_rva=target, rival_rva=rival,
                          **{k: rule[k] for k in ("hypothesis", "alternative", "falsifier")})
        frozen = tool(binary, root, "freeze", train, prediction)
        binding = dict(schema="sledgehammer.simulated-prediction/1", build=build, goal=role,
                       project_revision=revision, candidate=target, rival=rival, protocol=fingerprint(PROTOCOL),
                       commitment=frozen["commitment"], frozen=fingerprint(root / "freeze.json"))
        write(root / "binding.json", binding)
        write(root / "alias.json", event_lead(binding, compare_events(events, outcomes, rule, target, criteria)))
        locked[role] = digest(encode(binding))
    # The second split is created only after freezing all three predictions.
    fresh, calls, markers = generate(home, tools, version, "test")
    check(build == fresh, "holdout build changed")
    check({r["launch"] for r in outcomes}.isdisjoint(r["launch"] for r in markers), "training launch reused")
    combined = home / "combined"
    shutil.copytree(train, combined)
    for trace in (home / "test/traces").glob("*.shtrace"):
        check(not (combined / trace.name).exists(), "trace collision")
        shutil.copyfile(trace, combined / trace.name)
    for rule in rules["roles"]:
        role = rule["id"]
        if role not in locked:
            continue
        root = home / role
        binding, frozen = read(root / "binding.json"), read(root / "freeze.json")
        check(digest(encode(binding)) == locked[role] and binding["frozen"] == fingerprint(root / "freeze.json")
              and binding["protocol"] == fingerprint(PROTOCOL), "changed prediction or protocol")
        test = labels(markers, rule)
        trial = dict(frozen, test=sorted({r["trace"] for r in test}), labels=test)
        response = tool(binary, root, "compare", combined, trial)
        candidate, rival = binding["candidate"], binding["rival"]
        training = compare_events(events, outcomes, rule, candidate, criteria)
        held = compare_events(calls, markers, rule, candidate, criteria)
        control = compare_events(calls, markers, rule, rival, criteria)
        supported = (response["verdict"] == "supported" and training["supported"]
                     and held["supported"] and not control["supported"])
        reports[role] = dict(status="fixture_supported" if supported else "unresolved",
                             candidate=candidate, rival=rival, commitment=locked[role],
                             differential=response["verdict"], training=training, test=held,
                             control=control, falsifier=rule["falsifier"])
    write(home / "predictions.json", reports)
    answers = read(home / "test/scoring/answers.json")
    judged = {r: e["candidate"] == answers[r] for r, e in reports.items() if e["status"] == "fixture_supported"}
    score = dict(schema="sledgehammer.simulated-lifecycle/1", build=build, project_revision=revision,
                 scope="synthetic", owner_confirmed=False, release_allowed=False, events=reports,
                 requested=len(rules["roles"]), correct=sum(judged.values()), judged=len(judged),
                 false_accepts=len(judged)-sum(judged.values()), abstained=len(reports)-len(judged))
    write(home / "score.json", score)
    return score


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tools", type=Path, default=TOOLS)
    parser.add_argument("--version", type=int, choices=(1, 2), default=1)
    cfg = parser.parse_args()
    PRIVATE.mkdir(exist_ok=True)
    output = Path(tempfile.mkdtemp(dir=PRIVATE, prefix="lifecycle-")) / "trial"
    print(output, flush=True)
    result = simulate(output, cfg.tools, cfg.version, "fixture-" + fingerprint(PROTOCOL))
    print(json.dumps({k: v for k, v in result.items() if k != "events"}, indent=2))
    raise SystemExit(int(result["correct"] != 3 or result["false_accepts"] != 0))
