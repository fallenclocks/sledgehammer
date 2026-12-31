"""Exercise Windows OCR and the real play learner on a toy economy, offline."""
import argparse
from collections import Counter
from decimal import Decimal, InvalidOperation
import hashlib
import json
from pathlib import Path
import random
import tempfile

from bridge import HERE, analyze, fingerprint, invoke, powershell, read, write

ROOT = HERE.parents[1]
ACTIONS = "ABCD"


class Game:
    """The simulator and scorer know the layout. The reader and planner don't."""
    def __init__(self, seed, variant):
        rng = random.Random(seed)
        self.build = hashlib.sha256(f"toy-v1/{seed}/{variant}".encode()).hexdigest()
        self.labels = ["Gold", "Health", "Energy"] if not variant else ["Coins", "Life", "Power"]
        self.slots = rng.sample(range(16, 128), 4)
        self.order = rng.sample(range(3), 3)
        effects = [(12, 0, 0), (-7, 15, 0), (0, -9, 11), (0, 0, -5)]
        if variant:
            effects = [(0, 12, -6), (8, 0, 0), (-4, 0, 9), (0, -7, 0)]
        rng.shuffle(effects)
        self.moves = dict(zip(ACTIONS, effects))
        self.variant = variant

    @staticmethod
    def initial(start):
        return [412 + start * 9, 218 + start * 7, 631 - start * 5]

    def advance(self, start, values, action):
        updated = [x + dx for x, dx in zip(values, self.moves[action])]
        if start >= 3 and action == "A":
            updated[0] += 3
        return updated

    def lines(self, values):
        return [f"{self.labels[j]} {values[j]}" for j in self.order]

    def record(self, folder, fixture, start, actions):
        values = self.initial(start)
        rows, frames, pictures = [], [], []
        for i, action in enumerate([None, *actions]):
            if action:
                values = self.advance(start, values, action)
            row = [0] * 128
            # A display copy tracks currency until a restart breaks the tie.
            for slot, value in zip(self.slots, [*values, values[0] if start == 1 else 800 + i]):
                row[slot] = value
            rows.append(row)
            name = f"frames/{i}.jpg"
            frames.append(dict(path=str(folder / name), lines=self.lines(values)))
            pictures.append(dict(type="frame", captured_ms=i*1000+500, written_ms=i*1000+600,
                                 file=name, game_window=True, keep="rolling", session=f"toy-{start}"))
        invoke([fixture, folder], dict(build=self.build, start=start, rows=rows))
        (folder / "frames").mkdir()
        invoke(powershell("render.ps1"), dict(frames=frames, font=["Arial", "Calibri"][self.variant],
                                             x=30 + self.variant * 90))
        (folder / "visual.jsonl").write_text(
            "".join(json.dumps(p) + "\n" for p in pictures), encoding="utf-8")
        trials = [dict(action=a, before_ms=i*1000+500, after_ms=i*1000+1500)
                  for i, a in enumerate(actions)]
        write(folder / "actions.json", dict(build=self.build, start=start, trials=trials))
        return rows

    def score(self, learned, notes, rows):
        expected = {"hud." + name.lower(): slot for name, slot in zip(self.labels, self.slots)}
        correct = sum(n["id"] in expected and n["shows"] ==
                      str(rows[n["t_ms"] // 1000][expected[n["id"]]]) for n in notes)
        hits, false = 0, 0
        for key, value in learned["values"].items():
            if not value["held"] or value["places"] != 1 or len(value["spots"]) != 1:
                continue
            spot = value["spots"][0]
            if (key in expected and "steps" not in spot and spot["type"] == "i32" and
                    spot.get("divide", 1) == 1 and
                    spot.get("global", -1) + spot.get("offset", 0) == 4 * expected[key]):
                hits += 1
            else:
                false += 1
        return dict(correct_notes=correct, emitted=len(notes), possible=len(rows)*3,
                    unique_held_correct=hits, unique_held_wrong=false, targets=len(expected))


def choose(predictions, questions):
    # Prioritize isolated changes to unresolved readings. Keep negative controls.
    pending = {q["id"] for q in questions if q["request"] == "vary_one_value"}
    changed = {a: {p["id"] for p in predictions if p["action"] == a and float(p["delta"])} for a in ACTIONS}
    order = sorted(ACTIONS, key=lambda a: (not bool(changed[a] & pending), len(changed[a]), a))
    return order + order[::-1] + order[1:] + order[:1]


def trial(root, tools, seed, variant, player=None):
    game = Game(seed, variant)
    first, second = root / "first", root / "restart"
    root.mkdir()
    explore = list(ACTIONS) + list(reversed(ACTIONS)) + list("BDAC")
    if player:
        explore = player(game, 1, "Explore each button three times. Watch which numbers change.")
    fixture = tools / "examples/hud_fixture.exe"
    discover = tools / "sledgehammer-discover.exe"
    reader = powershell("ocr.ps1")
    rows = game.record(first, fixture, 1, explore)
    learned, notes = analyze(first, discover, reader)
    questions = read(first / "discovery/questions.json")["questions"]
    predictions = read(first / "discovery/evidence.json")["predictions"]
    actions = choose(predictions, questions)
    write(root / "prediction.json", dict(build=game.build, predictions=predictions, planned=actions))
    if player:
        target = next((q["id"] for q in questions if q["request"] == "vary_one_value"), None)
        goal = f"Try changing {target} alone first." if target else "Try a different order."
        actions = player(game, 2, goal + "\nUse every button three times.")
    later = game.record(second, fixture, 2, actions)
    again, fresh = analyze(second, discover, reader, first / "learned.json")
    checks = read(second / "discovery/evidence.json")["checks"]
    # Reserve one action entirely and invalidate exactly one other prediction.
    challenge = root / "challenge"
    challenge_rows = game.record(challenge, fixture, 3, [a for a in actions if a != "D"])
    challenge_result, challenge_notes = analyze(challenge, discover, reader, first / "learned.json")
    changed = read(challenge / "discovery/evidence.json")["checks"]
    currency = "hud." + game.labels[0].lower()
    def expected(p):
        if p["action"] == "D":
            return "unresolved"
        if p["action"] == "A" and p["id"] == currency:
            return "contradicted"
        return "reproduced"

    expected_pairs = {(a, "hud." + label.lower()) for a in ACTIONS for label in game.labels}
    score = dict(first=game.score(learned, notes, rows), restart=game.score(again, fresh, later),
                 challenge_readings=game.score(challenge_result, challenge_notes, challenge_rows),
                 challenge=dict(Counter(p["status"] for p in changed)),
                 challenge_correct=({(p["action"], p["id"]) for p in changed} == expected_pairs
                                    and all(p["status"] == expected(p) for p in changed)),
                 ambiguous_first=any(q["id"] == currency and q["places"] == 2
                                     and q["request"] == "vary_one_value" for q in questions),
                 predictions=dict(Counter(p["status"] for p in checks)), possible_predictions=12)
    write(root / "knowledge.json", dict(build=game.build, evidence=["first", "restart", "challenge"],
                                        hypotheses=checks, challenge=changed, score=score))
    with (root / "findings.md").open("x", encoding="utf-8") as f:
        print("# Synthetic HUD observations\n\nThese predictions describe visible changes only.\n", file=f)
        print("| Action | Reading | Predicted change | Restart | Challenge |\n|---|---|---:|---|---|", file=f)
        results = {(p["action"], p["id"]): p["status"] for p in changed}
        for p in checks:
            status = results.get((p["action"], p["id"]), "missing")
            print("| {action} | {id} | {delta} | {status} |".format(**p), status, "|", file=f)
    return score


def passed(score):
    restart = score["restart"]
    return (restart["unique_held_correct"] == restart["targets"] and not restart["unique_held_wrong"]
            and score["challenge_correct"] and score["ambiguous_first"]
            and score["predictions"].get("reproduced") == score["possible_predictions"]
            and all(score[k]["correct_notes"] == score[k]["emitted"] == score[k]["possible"]
                    for k in ("first", "restart", "challenge_readings")))


def signatures(predictions):
    """Compare how a reading changes, ignoring button names, units and screen order."""
    changes = {a: {} for a in ACTIONS}
    for p in predictions:
        changes[p["action"]][p["id"]] = float(p["delta"])
    keys = set.intersection(*(set(values) for values in changes.values()))
    if not keys or any(set(values) != keys for values in changes.values()):
        return {}
    return {key: sorted((values[key] > 0, sum(bool(x) for x in values.values()))
                        for values in changes.values() if values[key]) for key in keys}


def shape_guesses(left, right):
    guesses = {}
    for key, shape in sorted(left.items()):
        matches = [k for k, other in right.items() if other == shape]
        if shape and len(matches) == 1 and list(left.values()).count(shape) == 1:
            guesses[key] = matches[0]
    return guesses


def isolated_change(rounds, probe, withheld):
    """Require a unique repeated deviation from this game's own stable restart predictions."""
    first, restart, challenge = rounds
    if (any(r["schema"] != "sledgehammer.hud-evidence/1" for r in rounds)
            or not first["build"] or len({r["build"] for r in rounds}) != 1
            or [r["start"] for r in rounds] != [1, 2, 3]):
        return None

    def index(rows):
        by_key = {(p["action"], p["id"]): p for p in rows}
        return by_key if len(by_key) == len(rows) else {}

    training, repeated, fresh = [index(r["predictions"]) for r in rounds]
    a, b = index(restart["checks"]), index(challenge["checks"])
    keys = {(button, field) for button in ACTIONS for _, field in training}
    observed = {k for k in keys if k[0] != withheld}
    if (len(keys) != 3 * len(ACTIONS) or training.keys() != repeated.keys() or fresh.keys() != observed
            or a.keys() != b.keys() or a.keys() != training.keys() or a.keys() != keys):
        return None
    deviations = []
    for key in sorted(keys):
        base = Decimal(training[key]["delta"])
        if (not base.is_finite() or a[key]["status"] != "reproduced" or a[key]["observations"] < 2
                or any(Decimal(items[key]["delta"]) != base for items in (a, b, repeated))):
            return None
        if key[0] == withheld:
            if b[key]["status"] != "unresolved" or b[key]["observations"] != 0:
                return None
            continue
        value = Decimal(fresh[key]["delta"])
        if not value.is_finite() or b[key]["observations"] < 2:
            return None
        if value == base:
            if b[key]["status"] != "reproduced":
                return None
        elif key[0] == probe and b[key]["status"] == "contradicted":
            deviations.append((key[1], value > base))
        else:
            return None
    return deviations[0] if len(deviations) == 1 else None


def challenged_guesses(guesses, variants):
    """The simulator pairs one rule change across variants. Never equate ordinary controls by name."""
    try:
        left, right = variants
        if left[0]["build"] != right[0]["build"]:
            a, b = [isolated_change(rounds, "A", "D") for rounds in variants]
            if (a and b and a[1] == b[1] and guesses.get(a[0]) == b[0]
                    and list(guesses.values()).count(b[0]) == 1):
                return {a[0]: b[0]}
    except (KeyError, TypeError, IndexError, ValueError, InvalidOperation):
        pass
    return {}


def transfer(directory):
    """Freeze shape guesses before inspecting the two held-out sessions. Score both methods."""
    def evidence(i, phase):
        root = directory / f"variant-{i}" / phase
        data = read(root / "discovery/evidence.json")
        if data["learned_sha256"] != fingerprint(root / "learned.json"):
            raise ValueError("changed HUD session")
        return data

    first = [evidence(i, "first") for i in range(2)]
    guesses = shape_guesses(*(signatures(r["predictions"]) for r in first))
    write(directory / "transfer-guesses.json", guesses)
    variants = [[start, evidence(i, "restart"), evidence(i, "challenge")] for i, start in enumerate(first)]
    supported = challenged_guesses(read(directory / "transfer-guesses.json"), variants)
    write(directory / "transfer-challenged.json", supported)
    roles = {"hud.gold": "hud.coins", "hud.health": "hud.life", "hud.energy": "hud.power"}

    def grade(proposals):
        correct = sum(roles.get(k) == v for k, v in proposals.items())
        return dict(correct=correct, wrong=len(proposals)-correct, abstained=len(roles.keys() - proposals.keys()))

    baseline, tested = grade(guesses), grade(supported)
    write(directory / "transfer-score.json", baseline)
    write(directory / "transfer-challenge-score.json", tested)
    return baseline, tested


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--tools", type=Path, default=ROOT / "target/debug")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--interactive", action="store_true", help="open the toy game for a screen player")
    mode.add_argument("--continuous", action="store_true", help="run the feedback loop unattended")
    mode.add_argument("--skydive", action="store_true", help="one continuous window with automatic fallback")
    parser.add_argument("--idle-seconds", type=int, default=20, help="seconds before the lab chooses a move")
    mode.add_argument("--replay", help="repeat a twelve-button sequence in both rounds (three of each)")
    args = parser.parse_args()
    if not 1 <= args.idle_seconds <= 300:
        parser.error("--idle-seconds must be between 1 and 300")
    player = None
    if args.interactive:
        from player import play
        player = play
    elif args.replay is not None:
        if Counter(args.replay) != Counter(ACTIONS * 3):
            parser.error("--replay needs three each of A, B, C and D")
        def player(game, start, request):
            return list(args.replay)
    private = ROOT / ".sledgehammer-local"
    private.mkdir(exist_ok=True)
    directory = Path(tempfile.mkdtemp(prefix="hud-", dir=private))
    print(directory, flush=True)
    if args.continuous or args.skydive:
        from feedback import run
        games = [Game(args.seed+i, i) for i in range(2)]
        raise SystemExit(run(directory, args, games))
    results = [trial(directory / f"variant-{i}", args.tools, args.seed+i, i, player) for i in range(2)]
    write(directory / "score.json", results)
    print(json.dumps(results, indent=2))
    baseline, tested = transfer(directory)
    print("Experimental role transfer (shape only)", baseline)
    print("After the paired rule change", tested)
    raise SystemExit(0 if all(map(passed, results)) and tested == dict(correct=1, wrong=0, abstained=2) else 1)
