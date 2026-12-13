"""Guided, manually confirmed trials. Only reads the existing recorder's own trace."""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import random
import struct
import subprocess
import time


def sha(path):
    with path.open("rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


def save(path, obj):
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(obj, indent=2), encoding="utf-8")
    tmp.replace(path)


def read(path):
    return json.loads(path.read_bytes())


class Guide:
    """Run off recorder time alone. A timed-out or interrupted trial cannot count."""
    def __init__(self, config, seed):
        self.cfg = config
        self.pending = []
        rand = random.Random(seed)
        for _ in range(config["repetitions"]):
            batch = list(config["actions"])
            rand.shuffle(batch)
            self.pending.extend(batch)
        self.total = len(self.pending)
        self.trials = []
        self.rejected = []
        self.phase = "load"
        self.gate = 0
        self.retries = 0
        self.start = 0

    def next_prompt(self, now, reset):
        if not self.pending:
            self.phase = "done"
            return "Session complete. Please quit the game normally to the desktop."
        self.phase = "ready"
        action = self.cfg["actions"][self.pending[0]]
        self.gate = now + 1200
        return f"{reset} Next. {action}. Pause when ready."

    def reject(self, now, reason):
        self.rejected.append(dict(action=self.pending[0], t_ms=self.start, reason=reason))
        self.retries += 1
        if self.retries >= 2:
            self.retries = 0
            self.pending.pop(0)
            return self.next_prompt(now, "Skipped. Reset.")
        return self.next_prompt(now, "Not counted. Reset and retry.")

    def tick(self, frame):
        if self.phase == "done" or not frame["ready"] or not frame["leaf"]:
            return
        now = frame["clock"]
        if self.phase in ("action", "confirm") and (
                not frame["focused"] or frame["safe_since"] > self.start - self.cfg["criteria"]["before_ms"]):
            return self.reject(now, "interruption")
        if not frame["focused"]:
            return
        marks = [m for m in frame["markers"] if m >= self.gate and m >= frame["safe_since"]]
        if len(marks) > 1 or (marks and now - marks[0] > 450):
            if self.phase in ("action", "confirm"):
                return self.reject(now, "ambiguous or delayed marker")
            return "Please tap Pause once more."
        if self.phase == "load" and marks:
            return self.next_prompt(now, "Begin.")
        if self.phase == "ready" and marks:
            if marks[0] - frame["safe_since"] < self.cfg["criteria"]["before_ms"]:
                return "Wait a moment. Tap Pause again."
            self.start = marks[0]
            self.phase = "action"
            return "GO"
        if self.phase == "action" and now >= self.start + self.cfg["criteria"]["after_ms"] + 200:
            self.phase = "confirm"
            self.gate = now + 250
            return "Confirm."
        if self.phase == "confirm":
            if marks and marks[0] <= self.start + 12000:
                self.trials.append(dict(action=self.pending.pop(0), t_ms=self.start, confirm_ms=marks[0]))
                self.retries = 0
                return self.next_prompt(now, "Saved. Reset.")
            if now >= self.start + 12000:
                return self.reject(now, "not confirmed")


class Voice:
    """Local Windows speech. No microphone, network, output volume or input hooks."""
    def __init__(self):
        command = """
$ErrorActionPreference='Stop'
Add-Type -AssemblyName System.Speech
$s=New-Object System.Speech.Synthesis.SpeechSynthesizer
$s.Rate=2
$s.SetOutputToDefaultAudioDevice()
[Console]::WriteLine('ready')
while ($null -ne ($line=[Console]::ReadLine())) {
  $s.Speak([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($line)))
  [Console]::WriteLine('ok')
}
$s.Dispose()
"""
        self.process = subprocess.Popen(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", command],
                                        stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        if self.process.stdout.readline().strip() != b"ready":
            raise RuntimeError("Windows speech unavailable")

    def say(self, text):
        import winsound
        print(text, flush=True)
        if text == "GO":
            winsound.Beep(1000, 170)
        else:
            self.process.stdin.write(base64.b64encode(text.encode()) + b"\n")
            self.process.stdin.flush()
            if self.process.stdout.readline().strip() != b"ok":
                raise RuntimeError("Speech stopped")

    def close(self):
        self.process.stdin.close()
        self.process.wait(timeout=10)


class Stream:
    def __init__(self, tool, build):
        self.p = subprocess.Popen([tool, "guide-stream", build], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        self.digest = hashlib.sha256()
        self.offset = 0
        self.marks = []
        self.frame = None

    def push(self, data):
        self.p.stdin.write(struct.pack("<I", len(data)) + data)
        self.p.stdin.flush()
        line = self.p.stdout.readline()
        if not line:
            raise RuntimeError("Recorder trace rejected. Check the build and recorder version.")
        self.frame = json.loads(line)
        self.marks.extend(self.frame["markers"])
        self.offset += len(data)
        self.digest.update(data)
        return self.frame

    def tail(self, path):
        with path.open("rb") as f:
            if f.seek(0, 2) < self.offset:
                raise RuntimeError("Recording was replaced")
            f.seek(self.offset)
            data = f.read(1 << 20)
        return self.push(data) if data else None

    def close(self):
        self.p.stdin.close()
        if self.p.wait(timeout=10):
            raise RuntimeError("Trace reader failed")


def check(cfg, tool):
    if sha(Path(cfg["exe"])) != cfg["build"]:
        raise ValueError("Executable changed. Prepare a fresh experiment for this build.")
    for filename, digest in cfg["bundle_files"].items():
        if sha(Path(cfg["bundle"]) / filename) != digest:
            raise ValueError("The selected recorder bundle has changed: " + filename)
    if not 5 <= cfg["repetitions"] <= 12 or not 500 <= cfg["criteria"]["after_ms"] <= 6000:
        raise ValueError("Invalid trial parameters")
    for case in cfg["cases"]:
        names = [case[k] for k in ("action", "negative", "confounder")]
        if len(set(names)) != 3 or not all(x in cfg["actions"] for x in names):
            raise ValueError("Invalid case")
    reader = Stream(tool, cfg["build"])
    header = b"SHTRACE1\x02\x64\x40" + cfg["build"].encode()
    try:
        ready = reader.push(header)
        if not ready["ready"] or ready["window_ms"] != 100:
            raise RuntimeError("Incompatible guide reader")
    finally:
        reader.close()


def verify_recording(record_dir, reader, guide, cfg):
    traces = list(record_dir.glob("*/record/*.shtrace"))
    if len(traces) != 1:
        raise RuntimeError("Expected exactly one saved recording")
    path = traces[0]
    # A normal exit can lose a short final tail. Every accepted span must
    # already be complete and the full observed prefix must survive the copy.
    with path.open("rb") as f:
        remaining = reader.offset
        digest = hashlib.sha256()
        while remaining:
            data = f.read(min(1 << 20, remaining))
            if not data:
                raise RuntimeError("Saved trace shorter than monitored prefix")
            digest.update(data)
            remaining -= len(data)
    if digest.digest() != reader.digest.digest():
        raise RuntimeError("Saved recording differs from the monitored trace")
    marks = set(reader.marks)
    if not guide.trials or any(t["t_ms"] not in marks or t["confirm_ms"] not in marks
                               for t in guide.trials):
        raise RuntimeError("No valid, confirmed recorder trials")
    return dict(build=cfg["build"], digest=sha(path), trials=guide.trials, rejected=guide.rejected,
                complete=not guide.pending, source="manual", window_ms=reader.frame["window_ms"])


def record(root, cfg, tool, split, voice):
    install = Path(cfg["exe"]).parent
    scratch = install / "Sledgehammer"
    if scratch.exists() or (install / "version.dll").exists():
        raise RuntimeError("Existing scratch or proxy present. No changes made.")
    directory = root / "recordings" / split
    directory.mkdir(parents=True, exist_ok=True)
    if any(directory.iterdir()):
        raise RuntimeError("A run already exists for this split. Preserve it for review.")
    guide = Guide(cfg, cfg["seed"] + (split == "test"))
    reader = Stream(tool, cfg["build"])
    journal = root / (split + "-progress.json")
    def progress():
        save(journal, dict(phase=guide.phase, pending=guide.pending, trials=guide.trials,
                           rejected=guide.rejected, start=guide.start, clock=reader.frame["clock"] if reader.frame else 0))
    progress()
    bundle = Path(cfg["bundle"])
    # A PowerShell 7 host can pass incompatible modules to Windows PowerShell.
    windows_ps = Path(os.environ["SystemRoot"]) / "System32/WindowsPowerShell/v1.0"
    env = dict(os.environ, PSModulePath=str(windows_ps / "Modules"))
    cmd = [windows_ps / "powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", bundle / "selftest.ps1",
           "-Game", cfg["profile"], "-Scenario", "record", "-GameDir", install,
           "-OutDir", directory, "-RecordMinutes", "45", "-HarvestSeconds", "120", "-NoOpen"]
    voice.say("Starting the recorder. " + cfg["setup"])
    child = subprocess.Popen(cmd, cwd=bundle, env=env)
    trace = None
    announced = False
    try:
        while child.poll() is None:
            time.sleep(.045)
            if guide.phase == "done":
                continue
            if trace is None:
                files = list((scratch / "_runtime" / "traces").glob("*.shtrace"))
                if not files:
                    continue
                if len(files) != 1:
                    raise RuntimeError("Unexpected additional trace")
                trace = files[0]
            try:
                frame = reader.tail(trace)
            except FileNotFoundError:
                continue
            if not frame:
                continue
            if frame["clock"] >= 30000 and not frame["leaf"]:
                raise RuntimeError("No leaf samples recorded in 30 seconds")
            if not announced and frame["leaf"] and frame["focused"]:
                announced = True
                voice.say("Recording. When in position, press Pause to begin.")
                progress()
                continue
            cue = guide.tick(frame)
            if cue:
                if cue == "GO":
                    voice.say(cue)
                progress()
                if cue != "GO":
                    voice.say(cue)
            if frame["clock"] >= 44 * 60000 and guide.phase != "done":
                voice.say("One minute left. Quit to desktop normally now.")
                break
    except Exception:
        voice.say("Guide stopped. Please quit the game normally. Keep the recorder window open.")
        raise
    finally:
        child.wait()
        reader.close()
    if child.returncode:
        raise RuntimeError("Recorder reported a failure. Preserve this session for review.")
    if guide.phase != "done":
        raise RuntimeError("Session incomplete. Saved progress and recordings remain private for review.")
    result = verify_recording(directory, reader, guide, cfg)
    save(root / (split + ".json"), result)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("config", type=Path)
    parser.add_argument("mode", choices=("check", "train", "test", "score"))
    args = parser.parse_args()
    root = args.config.resolve().parent
    cfg = read(args.config)
    tool = Path(cfg["tool"])
    if args.mode != "score":
        check(cfg, tool)
        voice = Voice()
        try:
            if args.mode == "check":
                voice.say("Voice check. On the beep, perform the action. After confirm, tap Pause only if it worked.")
                voice.say("GO")
                return
            if args.mode == "test":
                if not (root / "train.json").exists() or not (root / "frozen.json").exists():
                    raise RuntimeError("Score training before recording validation")
                if sha(root / "frozen.json") != (root / "frozen.sha256").read_text().strip():
                    raise RuntimeError("Frozen plans changed")
            elif (root / "frozen.json").exists():
                raise RuntimeError("This experiment is already frozen")
            record(root, cfg, tool, args.mode, voice)
            voice.say("Recording saved. Checking the evidence.")
        finally:
            voice.close()
    from scoring import score
    report = score(root, tool, cfg)
    print("Local report", report, flush=True)


if __name__ == "__main__":
    main()
