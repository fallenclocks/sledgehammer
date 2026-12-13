"""Private, game-independent benchmark. See docs/BENCHMARK.md."""

import argparse
import hashlib
import json
import os
import random
import secrets
import subprocess
from pathlib import Path


SOURCE = Path(__file__).with_name("ledger.rs").resolve()
EXE = "ledger.exe" if os.name == "nt" else "ledger"
BUILDS = ("v1", "v2")
# The balance changes here are checked independently of the app's call records.
DELTAS = {"deposit": (1, 0), "withdraw": (-1, 0),
          "reserve": (-1, 1), "release": (1, -1)}
ACTIONS = (*DELTAS, "preview")


def save(path, value):
    path.write_bytes((json.dumps(value, indent=2, sort_keys=True) + "\n").encode())


def parse(data):
    def unique(items):
        result = dict(items)
        if len(result) != len(items):
            raise ValueError("duplicate JSON key")
        return result

    return json.loads(data, object_pairs_hook=unique)


def load(path):
    return parse(path.read_bytes())


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def varint(n):
    """Unsigned LEB128, for sledgehammer-trace/src/format.rs."""
    data = bytearray()
    while n >= 128:
        data.append(128 | (n & 127))
        n >>= 7
    data.append(n)
    return data


def trace(build, rows):
    # Synthetic 100 ms windows. One synthetic sample per instrumented entry.
    data = bytearray(b"SHTRACE1\x02\x64\x40" + build.encode())
    dt = 0
    for row in rows:
        for hits in row["windows"]:
            counts = varint(len(hits))
            prev = 0
            for rva in sorted(hits):
                if rva <= prev:
                    raise ValueError("expected distinct positive function RVAs")
                counts += varint(rva - prev) + varint(1)
                prev = rva
            data += b"\x01" + varint(dt * 2) + varint(len(hits)) + counts * 2
            dt = 100
    return data + b"\x03" + varint(200) + b"\x0arecord_end\x00"


def observe(exe, split):
    rng = random.Random(714 if split == "train" else 821)
    trials = []
    for _ in range(6):
        state = [rng.randrange(50, 200), rng.randrange(50, 200)]
        amount = rng.randrange(1, 40)
        trials.extend((action, state, amount) for action in ACTIONS)
    rng.shuffle(trials)
    commands = "".join(f"{act} {a} {b} {n}\n" for act, (a, b), n in trials)
    lines = subprocess.check_output([exe], input=commands, text=True).splitlines()
    rows = []
    for (action, state, amount), line in zip(trials, lines, strict=True):
        pre, post, a, b, displayed = json.loads(line)
        x, y = DELTAS.get(action, (0, 0))
        if [a, b, displayed] != [state[0] + x * amount, state[1] + y * amount, a + b]:
            raise ValueError(f"unexpected ledger outcome for {action}")
        rows.append(dict(action=action, before=state, after=[a, b], amount=amount,
                         windows=[pre, post]))
    return rows


def labels_for(trace_id, rows, target):
    labels = []
    for i, row in enumerate(rows):
        action = row["action"]
        role = "positive" if action == target else (
            "matched_negative" if action == "preview" else "confounder")
        labels.append(dict(trace=trace_id, t_ms=200 * i + 100, role=role,
                           cohort=action, source="independent_marker"))
    return labels


def prepare(root):
    root.mkdir(parents=True)  # Never reuse an old run.
    blind = root / "blind"
    blind.mkdir()
    evidence = {
        "schema": 1,
        "task": ("For each build and operation, identify its balance-changing function "
                 "or answer null. State is [available, reserved]. Deltas are multiples "
                 "of amount. Windows list unordered functions before and after one action. "
                 "Previews leave state unchanged. Some functions support multiple actions."),
        "operations": DELTAS, "builds": {},
    }
    answers = {}
    for version in BUILDS:
        folder = root / "private" / version
        exe = folder / EXE
        folder.mkdir(parents=True)
        flags = ["--cfg", "second"] if version == "v2" else []
        subprocess.run(["rustc", "--edition=2021", "-Cstrip=symbols", "-Copt-level=2",
                        *flags, SOURCE, "-o", exe], check=True)
        build = digest(exe)
        sessions = {}
        for split in ("train", "test"):
            rows = observe(exe, split)
            file = folder / split / f"{split}.shtrace"
            file.parent.mkdir()
            file.write_bytes(trace(build, rows))
            save(folder / f"{split}.json", rows)
            sessions[split] = file, rows

        trace_file, training = sessions["train"]
        train_id = digest(trace_file)
        if train_id == digest(sessions["test"][0]):
            raise ValueError("reused session")
        rvas = {rva for row in training for hits in row["windows"] for rva in hits}
        tokens = {rva: secrets.token_hex(8) for rva in rvas}
        save(folder / "tokens.json", tokens)
        observations = []
        for row in training:
            windows = [sorted(tokens[r] for r in hits) for hits in row["windows"]]
            observations.append(dict(before=row["before"], after=row["after"],
                                     amount=row["amount"], windows=windows))
        evidence["builds"][version] = dict(exe_sha256=build, trials=observations,
                                          functions=sorted(tokens.values()))
        oracle = list(map(int, subprocess.check_output([exe, "oracle"]).splitlines()))
        if len(set(oracle)) != len(DELTAS) or not set(oracle) <= rvas:
            raise ValueError("invalid handler identities")
        for action, rva in zip(DELTAS, oracle, strict=True):
            for _, rows in sessions.values():
                if any((rva in row["windows"][1]) != (row["action"] == action)
                       for row in rows):
                    raise ValueError("handler failed controlled trial")
            answers[f"{version}.{action}"] = tokens[rva]
            criteria = dict(before_ms=100, after_ms=100, min_per_role=5,
                            min_score=0.5, min_margin=0.2)
            save(folder / f"{action}.json", dict(
                schema=1, exe_sha256=build, train=[train_id], criteria=criteria,
                labels=labels_for(train_id, training, action)))

    if len({b["exe_sha256"] for b in evidence["builds"].values()}) != len(BUILDS):
        raise ValueError("expected distinct executables")
    save(blind / "evidence.json", evidence)
    identity = digest(blind / "evidence.json")
    save(blind / "predictions.json", dict(evidence_sha256=identity,
                                          answers=dict.fromkeys(answers)))
    files = {p.relative_to(root).as_posix(): digest(p)
             for p in (root / "private").rglob("*") if p.is_file()}
    save(root / "private" / "oracle.json", dict(evidence_sha256=identity,
                                                answers=answers, files=files))


def tally(answers, key):
    total = len(key)
    correct = sum(answers[q] == key[q] for q in key)
    abstained = sum(answers[q] is None for q in key)
    attempted = total - abstained
    return dict(total=total, correct=correct, wrong=attempted - correct,
                abstained=abstained, coverage=attempted / total,
                accuracy=correct / total, precision=correct / attempted if attempted else None)


def score(root, path):
    key = load(root / "private" / "oracle.json")
    packet = (root / "blind" / "evidence.json").read_bytes()
    if hashlib.sha256(packet).hexdigest() != key["evidence_sha256"]:
        raise ValueError("changed evidence")
    for name, sha in key["files"].items():
        if digest(root / name) != sha:
            raise ValueError(f"changed run input {name}")
    options = parse(packet)["builds"]
    with path.open("rb") as stream:
        data = stream.read(16385)
    if len(data) > 16384:
        raise ValueError("response exceeds 16 KiB")
    pred = parse(data)
    if (not isinstance(pred, dict) or set(pred) != {"evidence_sha256", "answers"}
            or pred["evidence_sha256"] != key["evidence_sha256"]):
        raise ValueError("invalid prediction envelope or stale evidence digest")
    answers = pred["answers"]
    if not isinstance(answers, dict) or answers.keys() != key["answers"].keys():
        raise ValueError("supply every question exactly once")
    baseline = {}
    for q, answer in answers.items():
        choices = options[q.split(".")[0]]["functions"]
        if answer is not None and answer not in choices:
            raise ValueError(f"unknown function for {q}")
        baseline[q] = choices[0]  # Blind to trial observations and answer key.
    return dict(evidence_sha256=key["evidence_sha256"],
                predictions_sha256=hashlib.sha256(data).hexdigest(),
                result=tally(answers, key["answers"]),
                blind_baseline=tally(baseline, key["answers"]),
                by_build={v: tally(answers, {q: k for q, k in key["answers"].items()
                                            if q.startswith(v + ".")}) for v in BUILDS})


def pipeline(root, tool):
    """Select on the training directory only. Freeze choices before testing."""
    predictions = load(root / "blind" / "predictions.json")
    frozen = {}
    for version in BUILDS:
        folder = root / "private" / version
        tokens = load(folder / "tokens.json")
        for action in DELTAS:
            q = f"{version}.{action}"
            plan = folder / f"{action}.json"
            ranked = json.loads(subprocess.check_output(
                [tool, "differential", "--recordings", folder / "train", "--plan", plan]))
            if ranked["verdict"] != "ranked":
                raise ValueError(f"no ranked candidates for {q}")
            candidate = ranked["candidates"][0]["rva"]
            predictions["answers"][q] = tokens[str(candidate)]
            # Pick the most frequent other function on training trials.
            rows = load(folder / "train.json")
            rival = max((int(r) for r in tokens if int(r) != candidate),
                        key=lambda r: sum(r in row["windows"][1] for row in rows))
            prediction = root / f"{q}.predict.json"
            save(prediction, dict(
                training=load(plan), candidate_rva=candidate, rival_rva=rival,
                hypothesis=f"The candidate is specific to {action}.",
                alternative="Both functions participate in every refresh.",
                falsifier="Reject if specificity falls below 0.5 or margin below 0.2."))
            frozen[q] = json.loads(subprocess.check_output(
                [tool, "freeze", "--recordings", folder / "train", "--plan", prediction]))
    path = root / "pipeline.json"
    save(path, predictions)
    results = {}
    for q, experiment in frozen.items():
        version, action = q.split(".")
        folder = root / "private" / version
        test_id = digest(folder / "test" / "test.shtrace")
        experiment["test"] = [test_id]
        experiment["labels"] = labels_for(test_id, load(folder / "test.json"), action)
        plan = root / f"{q}.compare.json"
        save(plan, experiment)
        comparison = json.loads(subprocess.check_output(
            [tool, "compare", "--recordings", folder, "--plan", plan]))
        results[q] = comparison["verdict"]
    return dict(score(root, path), comparisons=results)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(required=True, dest="command")
    for name in ("prepare", "score", "pipeline"):
        command = commands.add_parser(name)
        command.add_argument("root", type=Path)
        if name == "score":
            command.add_argument("predictions", type=Path)
        if name == "pipeline":
            command.add_argument("--tool", type=Path, required=True)
    args = parser.parse_args()
    root = args.root.resolve()
    try:
        if args.command == "prepare":
            prepare(root)
            print(root / "blind")
            return
        if args.command == "score":
            result = score(root, args.predictions)
        else:
            result = pipeline(root, args.tool.resolve())
        print(json.dumps(result, indent=2))
    except (ValueError, OSError, RecursionError, subprocess.CalledProcessError) as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    main()
