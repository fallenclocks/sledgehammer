"""Continuous HUD experiments. Only the synthetic game receives button presses."""
from collections import Counter
import json

from bridge import analyze, powershell, read, write

BUTTONS = "ABCD"
MAX_MOVES = 20
MAX_STALE = 5


def decide(evidence, questions, counts, labels):
    """Pick the least tested action, preferring isolated changes to ambiguous readings."""
    predictions = evidence["predictions"]
    checks = evidence["checks"]
    pending = {q["id"] for q in questions if q["request"] == "vary_one_value"}
    changed = {a: set() for a in BUTTONS}
    for p in checks or predictions:
        if float(p["delta"]):
            changed[p["action"]].add(p["id"])
    covered = Counter(p["action"] for p in predictions if p["id"] in labels)
    disputed = {p["action"] for p in checks if p["status"] == "contradicted"}
    missing = [a for a in BUTTONS if covered[a] < len(labels)]
    options = missing or list(BUTTONS)

    def rank(a):
        return (a not in disputed, counts[a], not bool(changed[a] & pending), len(changed[a]), a)

    action = min(options, key=rank)
    if action in disputed and missing:
        why = "The old rule failed. Test the same action again."
    elif changed[action] & pending:
        why = "Separate candidates for " + ", ".join(sorted(changed[action] & pending)) + "."
    elif not counts[action]:
        why = "Test an unused button and compare every reading."
    elif action in missing:
        why = "Repeat a trial to test whether its effect is stable."
    else:
        why = "Collect another observation to separate remaining candidates."
    return action, why


def evaluate(evidence, questions, labels):
    pairs = {(a, k) for a in BUTTONS for k in labels}
    predicted = {(p["action"], p["id"]) for p in evidence["predictions"]}
    verified = {(p["action"], p["id"]) for p in evidence["checks"] if p["status"] == "reproduced"}
    conflicts = [p for p in evidence["checks"] if p["status"] == "contradicted"]
    held = {q["id"] for q in questions if q["held"] and q["places"] == q["routes"] == 1
            and q["request"] == "test_meaning"}
    return dict(predicted=len(predicted & pairs), reproduced=len(verified & pairs),
                held=len(held & labels), conflicts=conflicts,
                ready=predicted == pairs, verified=verified == predicted == pairs and held == labels)


def experiment(directory, tools, game, variant):
    folder = directory / f"variant-{variant}"
    folder.mkdir()
    prior = None
    history = []
    seen_change = False
    labels = {"hud." + line.split()[0].lower() for line in game.lines(game.initial(1))}
    total = len(BUTTONS)*len(labels)
    for start in range(1, 5):
        actions = []
        values = game.initial(start)
        counts = Counter()
        best = stale = 0
        facts = dict(predictions=[], checks=[])
        questions = []
        if prior:
            facts = read(prior.parent / "discovery/evidence.json")
            questions = read(prior.parent / "discovery/questions.json")["questions"]
        progress = {
            1: "Explore the buttons. Test each effect twice.",
            2: "Fresh start. Check the predictions and separate identical readings.",
            3: "Look for a change in the rules. Repeat anything surprising.",
            4: "Fresh start. Verify the revised rules.",
        }[start]
        for move in range(1, MAX_MOVES+1):
            suggested, reason = decide(facts, questions, counts, labels)
            state = dict(variant=variant, start=start, move=move, readings=game.lines(values),
                         suggested=suggested, reason=reason, progress=progress,
                         counts=dict(counts), previous=actions[-1] if actions else None)
            action, source = yield state
            if action not in tuple(BUTTONS) or source not in ("window", "planner", "timeout"):
                raise ValueError("unknown HUD input")
            actions.append(action)
            counts[action] += 1
            before = values
            values = game.advance(start, values, action)
            turn = folder / f"start-{start}-move-{move:02d}"
            rows = game.record(turn, tools / "examples/hud_fixture.exe", start, actions)
            learned, notes = analyze(turn, tools / "sledgehammer-discover.exe", powershell("ocr.ps1"),
                                     prior, log_path=turn / "play.log")
            facts = read(turn / "discovery/evidence.json")
            questions = read(turn / "discovery/questions.json")["questions"]
            status = evaluate(facts, questions, labels)
            if start == 3 and status["conflicts"]:
                seen_change = True
            changed = [f"{a.split()[0]} {int(b.split()[1])-int(a.split()[1]):+}"
                       for a, b in zip(game.lines(before), game.lines(values)) if a != b]
            progress = (f"{action} ({source}) changed {', '.join(changed) or 'nothing'}\n"
                        f"Rules {status['predicted']}/{total}   Repeated {status['reproduced']}/{total}"
                        f"   Held {status['held']}/{len(labels)}   Conflicts {len(status['conflicts'])}")
            entry = dict(variant=variant, start=start, move=move, action=action, source=source,
                         suggested=suggested, observed=game.lines(values), **status)
            with (directory / "turns.jsonl").open("a", encoding="utf-8") as log:
                print(json.dumps(entry), file=log)
            print(f"Game {variant+1} / start {start} / move {move} [{source}] {progress}", flush=True)
            # Only observed evidence drives the next move. The simulator grades after stopping.
            done = (start == 1 and status["ready"] or start in (2, 4) and status["verified"]
                    or start == 3 and status["ready"] and seen_change)
            measure = sum(min(counts[a], 2) for a in BUTTONS) + sum(
                status[key] for key in ("predicted", "reproduced", "held"))
            stale = 0 if measure > best else stale + 1
            best = max(measure, best)
            if done or stale >= MAX_STALE or move == MAX_MOVES:
                score = game.score(learned, notes, rows)
                history.append(dict(start=start, moves=move, folder=turn.name, score=score,
                                    rules=facts["predictions"], **status))
                if not done:
                    return dict(status="stalled", sessions=history)
                if score["correct_notes"] != score["emitted"] or score["unique_held_wrong"] or (start in (2, 4) and
                        score["unique_held_correct"] != score["targets"]):
                    return dict(status="failed_grade", sessions=history)
                prior = turn / "learned.json"
                break
    return dict(status="complete", sessions=history)


def loop(directory, tools, games):
    results = []
    for i, game in enumerate(games):
        result = yield from experiment(directory, tools, game, i)
        results.append(result)
        write(directory / f"variant-{i}" / "summary.json", result)
    write(directory / "score.json", results)
    report(directory, results)
    return all(r["status"] == "complete" for r in results)


def report(directory, results):
    turns = (directory / "turns.jsonl").read_text(encoding="utf-8").splitlines()
    sources = Counter(json.loads(line)["source"] for line in turns)
    with (directory / "findings.md").open("x", encoding="utf-8") as out:
        print("# Continuous HUD run\n", file=out)
        print(f"Window actions {sources['window']} • Automatic fallbacks {sources['timeout']} "
              f"• Headless actions {sources['planner']}\n", file=out)
        for index, result in enumerate(results):
            print(f"## Game {index+1} — {result['status']}\n", file=out)
            sessions = result["sessions"]
            for s in sessions:
                print(f"- Start {s['start']} used {s['moves']} actions. "
                      f"{s['reproduced']} predictions repeated, {len(s['conflicts'])} contradicted, "
                      f"{s['held']} unique readings held.", file=out)
            print("\n| Button | Reading | " + " | ".join(f"Start {s['start']}" for s in sessions)
                  + " |", file=out)
            print("|---|---|" + "---:|" * len(sessions), file=out)
            tables = [{(p["action"], p["id"]): p["delta"] for p in s["rules"]} for s in sessions]
            for a, key in sorted(set().union(*tables)):
                print(f"| {a} | {key} | " + " | ".join(t.get((a, key), "?") for t in tables)
                      + " |", file=out)
            print(file=out)


def automatic(stream):
    try:
        state = next(stream)
        while True:
            state = stream.send((state["suggested"], "planner"))
    except StopIteration as stop:
        return stop.value


def run(directory, args, games):
    write(directory / "run.json", dict(schema="sledgehammer.hud-loop/1", seed=args.seed,
                                      mode="window" if args.skydive else "planner"))
    stream = loop(directory, args.tools, games)
    if args.skydive:
        from player import continuous
        success = continuous(stream, args.idle_seconds)
    else:
        success = automatic(stream)
    print("Complete" if success else "Incomplete", directory, flush=True)
    return 0 if success else 1
