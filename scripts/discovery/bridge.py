"""Local, offline handoff between a play recording, a screen reader and a player."""
import argparse
import base64
from decimal import Decimal
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys

from evidence import ACTION, effects, predict, verify

HERE = Path(__file__).resolve().parent
ID = re.compile(r"[a-z][a-z0-9_]*(?:\.[a-z][a-z0-9_]*){1,4}")
NUMBER = re.compile(r"-?[0-9]{1,12}(?:\.[0-9]{1,4})?")


def read(path):
    return json.loads(path.read_text(encoding="utf-8-sig"))


def write(path, value):
    with path.open("x", encoding="utf-8") as output:
        json.dump(value, output, indent=2, allow_nan=False)


def powershell(name):
    return ["powershell.exe", "-NoProfile", "-NonInteractive", "-File", HERE / name]


def invoke(command, payload):
    reply = subprocess.run(command, input=json.dumps(payload).encode("ascii"),
                           stdout=subprocess.PIPE, check=True, timeout=120)
    return reply.stdout.decode("utf-8-sig").splitlines()


def frames(folder, session):
    root = folder.resolve(strict=True)
    seen = set()
    source = None
    with (root / "visual.jsonl").open(encoding="utf-8-sig") as stream:
        for line in stream:
            record = json.loads(line)
            if record["type"] == "gap":
                continue
            if record["type"] != "frame" or record["game_window"] is not True:
                raise ValueError("expected verified game frames only")
            if source is None:
                source = record["session"]
            if not source or source != record["session"]:
                raise ValueError("mixed visual sessions")
            t = record["captured_ms"]
            if type(t) is not int or not 0 <= t <= session["ms"] or t in seen:
                raise ValueError("invalid or duplicate capture time")
            seen.add(t)
            name = record["file"]
            if ":" in name or name.startswith(("/", "\\")) or ".." in Path(name).parts:
                raise ValueError("invalid image path")
            path = (root / name).resolve(strict=True)
            if not path.is_relative_to(root) or path.suffix.lower() not in (".jpg", ".jpeg", ".png"):
                raise ValueError("expected an image in the recording")
            yield t, path


def unique(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate observer key")
    return result


def observe(folder, session, command):
    pictures = sorted(frames(folder, session))
    notes = []
    for i in range(0, len(pictures), 8):
        batch = pictures[i:i + 8]
        images = []
        for _, path in batch:
            if not path.is_file() or path.stat().st_size > 8 << 20:
                raise ValueError("expected a regular image up to 8 MiB")
            data = path.read_bytes()
            if not data.startswith((b"\xff\xd8\xff", b"\x89PNG\r\n\x1a\n")):
                raise ValueError("invalid image header")
            images.append(base64.b64encode(data).decode("ascii"))
        lines = invoke(command, images)
        for (t, _), line in zip(batch, lines, strict=True):
            values = json.loads(line, object_pairs_hook=unique)
            if not isinstance(values, dict) or len(values) > 64:
                raise ValueError("expected at most 64 readings per picture")
            for key, value in sorted(values.items()):
                if len(key) > 80 or not ID.fullmatch(key) or not isinstance(value, str) or not NUMBER.fullmatch(value):
                    raise ValueError("invalid label or number")
                notes.append(dict(t_ms=t, id=key, shows=value))
    if not notes:
        raise ValueError("no readable HUD labels, abstaining")
    return notes


def plan(learned):
    tasks = []
    for key, v in sorted(learned["values"].items()):
        if v.get("wrong"):
            action, times = "review_reading", v["wrong"]
        elif v.get("look_at"):
            action, times = "inspect_frame", v["look_at"]
        elif not v["spots"] or v["places"] != 1 or len(v["spots"]) != 1:
            action, times = "vary_one_value", []
        elif not v["held"]:
            action, times = "repeat_after_restart", []
        else:
            action, times = "test_meaning", []
        task = dict(id=key, request=action, t_ms=times, places=v["places"],
                    routes=len(v["spots"]), held=v["held"])
        if "sure" in v:
            task["sure"] = v["sure"]
        tasks.append(task)
    tasks.sort(key=lambda q: list(DIRECTIONS).index(q["request"]))
    return dict(schema="sledgehammer.player-questions/1", build=learned["build"],
                start=learned["start"], questions=tasks)


def fingerprint(path):
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for block in iter(lambda: source.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def previous(earlier, prior):
    path = earlier.parent / "discovery/evidence.json"
    if not path.exists():
        return []
    saved = read(path)
    if (saved["schema"] != "sledgehammer.hud-evidence/1"
            or saved["learned_sha256"] != fingerprint(earlier)
            or any(saved[k] != prior[k] for k in ("build", "start"))):
        raise ValueError("prior predictions do not match earlier analysis")
    for p in saved["predictions"]:
        if (set(p) != {"action", "id", "delta"} or not ACTION.fullmatch(p["action"])
                or not ID.fullmatch(p["id"]) or not Decimal(p["delta"]).is_finite()):
            raise ValueError("invalid prior prediction")
    return saved["predictions"]


DIRECTIONS = {
    "review_reading": "Recheck the displayed number at the listed times before playing.",
    "inspect_frame": "Read the closest earlier picture at each listed time first.",
    "vary_one_value": "Try to change this reading alone. Include an interval where it stays still.",
    "repeat_after_restart": "Repeat with different displayed values after a fresh start.",
    "test_meaning": "Try an unrelated action as a control before assigning meaning.",
}


def select(questions, checks, analyst):
    """An optional analyst can prioritize questions or stop, never submit commands."""
    tasks = questions["questions"]
    if not analyst:
        return list(range(len(tasks)))
    packet = dict(schema="sledgehammer.analyst/1", questions=tasks, checks=checks)
    lines = invoke(analyst, packet)
    if len(lines) != 1:
        raise ValueError("expected one analyst reply")
    order = json.loads(lines[0])
    if (not isinstance(order, list) or any(type(i) is not int or not 0 <= i < len(tasks) for i in order)
            or len(set(order)) != len(order)):
        raise ValueError("expected unique question indices")
    return order


def analyze(folder, discover, observer, earlier=None, analyst=None, *, log_path=None):
    session = read(folder / "session.json")
    if session["schema"] != "sledgehammer.play/1" or session["memory_ms"] is None:
        raise ValueError("expected completed play recording")
    args = [discover.resolve(strict=True), "play", folder]
    predictions = []
    if earlier:
        prior = read(earlier)
        if (prior["schema"] != "sledgehammer.learned/1" or prior["build"] != session["build"]
                or prior["start"] == session["start"] or not prior["start"] or not session["start"]):
            raise ValueError("expected a different start of the same build")
        args.extend(["--earlier", earlier])
        predictions = previous(earlier, prior)
    out = folder / "discovery"
    if out.exists() or any((folder / name).exists() for name in ("learned.json", "learned.md", "moments.md")):
        raise FileExistsError("use a fresh recording copy to preserve existing analysis")
    notes = observe(folder, session, observer)
    trials = []
    if (folder / "actions.json").exists():
        log = read(folder / "actions.json")
        if any(log[k] != session[k] for k in ("build", "start")):
            raise ValueError("action log is for another session")
        trials = log["trials"]
    samples = effects(notes, trials, session["ms"])
    checks = verify(predictions, samples)
    out.mkdir()
    path = out / "notes.jsonl"
    with path.open("x", encoding="utf-8") as f:
        for note in notes:
            print(json.dumps(note), file=f)
    command = [*args, "--notes", path]
    if log_path:
        with log_path.open("xb") as log:
            subprocess.run(command, check=True, timeout=1800, stdout=log, stderr=subprocess.STDOUT)
    else:
        subprocess.run(command, check=True, timeout=1800, stdout=subprocess.DEVNULL)
    learned = read(folder / "learned.json")
    if learned["schema"] != "sledgehammer.learned/1" or any(
            learned[k] != session[k] for k in ("build", "start")):
        raise ValueError("unexpected analysis identity")
    questions = plan(learned)
    write(out / "evidence.json", dict(schema="sledgehammer.hud-evidence/1",
          build=session["build"], start=session["start"],
          learned_sha256=fingerprint(folder / "learned.json"),
          predictions=predict(samples), checks=checks))
    write(out / "questions.json", questions)
    order = select(questions, checks, analyst)
    write(out / "selection.json", order)
    with (out / "handoff.md").open("x", encoding="utf-8") as f:
        print("# Player handoff\n\nScreen labels are hypotheses. Use a separate recording for new play. "
              "Stay in the authorized offline session. Stop on an unexpected prompt, a change of "
              "window or an irreversible choice. Record capture times around each action.\n", file=f)
        if not order:
            print("Stop. No further observation requested.", file=f)
        for i in order:
            q = questions["questions"][i]
            times = f" Times in ms {q['t_ms']}." if q["t_ms"] else ""
            print(f"- `{q['id']}` — {DIRECTIONS[q['request']]}{times}", file=f)
        if checks:
            print("\n## Earlier screen predictions\n", file=f)
            for c in checks:
                print("- `{action}` / `{id}` — {status} ({observations} observations)".format(**c), file=f)
    return learned, notes


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("recording", type=Path)
    parser.add_argument("--discover", type=Path, required=True)
    parser.add_argument("--earlier", type=Path)
    parser.add_argument("--observer", type=Path, help="trusted local Python reader")
    parser.add_argument("--analyst", type=Path, help="trusted local Python question selector")
    options = parser.parse_args()
    reader = [sys.executable, options.observer] if options.observer else powershell("ocr.ps1")
    analyst = [sys.executable, options.analyst] if options.analyst else None
    analyze(options.recording, options.discover, reader, options.earlier, analyst)
    print(options.recording / "discovery" / "handoff.md")
