"""A local, foreground-only Story Mode coach. It never sends input to another app."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import ctypes
from ctypes import wintypes as win
import json
from pathlib import Path
import re
import subprocess
import tempfile
import time

from bridge import HERE, powershell, write

ROOT = HERE.parents[1]
SIGNALS = {
    "map": ("waypoint", "index", "marker", "legend", "zoom", "add marker", "set waypoint"),
    "satchel": ("satchel", "provisions", "tonics", "valuables", "ingredients", "materials",
                "kit", "documents", "recent", "discard", "cook", "read"),
}
HAZARD = re.compile(r"\b(online|multiplayer|matchmaking|join session|posse|purchase|overwrite|"
                    r"are you sure|delete save|wanted|law searching|mission failed|abandon mission|"
                    r"quit game|confirm payment|fast travel confirm)\b")


def classify(text):
    words = " " + re.sub("[^a-z0-9]+", " ", text.lower()) + " "
    if HAZARD.search(words):
        return "stop", []
    seen = {name: [k for k in keys if f" {k} " in words] for name, keys in SIGNALS.items()}
    # Count independent cue words, not the same phrase at two OCR scales.
    atlas = set(seen["map"]) - {"add marker", "set waypoint"}
    bag = set(seen["satchel"])
    is_map = len(atlas) >= 2 or bool({"set waypoint", "add marker"} & set(seen["map"]))
    is_bag = ("satchel" in bag and len(bag) >= 2 or
              len(bag & set(SIGNALS["satchel"][:9])) >= 2 and len(bag) >= 3)
    if is_map == is_bag:
        return "unknown", [] if is_map else sorted(atlas | bag)
    key = "map" if is_map else "satchel"
    return key, seen[key]


class Coach:
    def __init__(self):
        self.visits = []
        self.last = None
        self.streak = 0
        self.reason = None
        self.changed = 0
        self.common = set()

    def accept(self, sample, now):
        if self.reason:
            return
        screen, cues = sample
        if screen == "stop":
            self.reason = "possible online, unsafe or confirmation screen"
            return
        if now - self.changed >= 120:
            self.reason = "no new confirmed screen for two minutes"
            return
        if screen == "unknown" or screen != self.last:
            self.last, self.streak, self.common = screen, 0, set(cues)
        self.streak += 1
        self.common.intersection_update(cues)
        if screen == "unknown" or self.streak < 2:
            return
        if self.visits and self.visits[-1]["screen"] == screen:
            return
        if classify(" ".join(sorted(self.common)))[0] != screen:
            self.streak, self.common = 1, set(cues)
            return
        self.visits.append(dict(screen=screen, seconds=now, cues=sorted(self.common)))
        self.changed = now
        if len(self.visits) == 4:
            self.reason = "complete"

    def message(self):
        if self.reason:
            return "STOP  |  " + self.reason
        target = "map" if not self.visits or self.visits[-1]["screen"] == "satchel" else "satchel"
        prefix = f"SLEDGEHAMMER   {len(self.visits)}/4   |   "
        if self.streak == 1 and self.last in SIGNALS:
            return prefix + "Hold this view still for another sample."
        task = ("Find the world map. Leave its controls visible." if target == "map"
                else "Find the satchel. View only. Leave items alone.")
        if self.visits:
            task = "Back out first. " + task
        return prefix + task


class Panel:
    """A non-activating Windows status strip. No game hooks or focus changes."""
    def __init__(self):
        api = self.api = ctypes.WinDLL("user32", use_last_error=True)
        api.SetProcessDPIAware()
        api.CreateWindowExW.restype = win.HWND
        api.CreateWindowExW.argtypes = [win.DWORD, win.LPCWSTR, win.LPCWSTR, win.DWORD,
                                       ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int,
                                       win.HWND, win.HMENU, win.HINSTANCE, win.LPVOID]
        api.SetWindowPos.argtypes = [win.HWND, win.HWND, ctypes.c_int, ctypes.c_int,
                                     ctypes.c_int, ctypes.c_int, win.UINT]
        api.SetWindowTextW.argtypes = [win.HWND, win.LPCWSTR]
        api.DestroyWindow.argtypes = [win.HWND]
        api.ShowWindow.argtypes = [win.HWND, ctypes.c_int]
        # NOACTIVATE | TOOLWINDOW | TOPMOST | TRANSPARENT. STATIC, centered.
        self.hwnd = api.CreateWindowExW(0x080000A8, "STATIC", "", 0x80800001,
                                        0, 0, 0, 0, None, None, None, None)
        if not self.hwnd:
            raise ctypes.WinError(ctypes.get_last_error())

    def show(self, rect, text):
        x, y, w, h = rect
        width = min(860, int(w * .62))
        if w < 960 or h < 540:
            raise ValueError("game window too small for the coach")
        if not self.api.SetWindowTextW(self.hwnd, text) or not self.api.SetWindowPos(
                self.hwnd, -1, x + (w-width)//2, y + 8, width, 48, 0x50):
            raise ctypes.WinError(ctypes.get_last_error())
        self.pump()

    def pump(self):
        msg = win.MSG()
        while self.api.PeekMessageW(ctypes.byref(msg), None, 0, 0, 1):
            self.api.TranslateMessage(ctypes.byref(msg))
            self.api.DispatchMessageW(ctypes.byref(msg))

    def close(self):
        self.api.DestroyWindow(self.hwnd)


def sample(proc):
    proc.stdin.write(b"observe\n")
    proc.stdin.flush()
    line = proc.stdout.readline()
    if not line:
        raise RuntimeError("recorder stopped; see gate diagnostic")
    return json.loads(line)


def recognize(reader, image):
    reader.stdin.write(image.encode("ascii") + b"\n")
    reader.stdin.flush()
    line = reader.stdout.readline()
    if not line:
        raise ValueError("expected one local screen reading")
    text = json.loads(line)
    return classify(text), len(text.split())


def observe(proc, reader):
    data = sample(proc)
    if data is None:
        return None
    observation, words = recognize(reader, data["jpeg"])
    return data["rect"], observation, words


def run(args):
    private = ROOT / ".sledgehammer-local"
    private.mkdir(exist_ok=True)
    folder = Path(tempfile.mkdtemp(prefix="story-", dir=private))
    print(folder, flush=True)
    coach = Coach()
    panel = None
    rect = None
    started = time.monotonic()
    api = ctypes.WinDLL("user32")
    api.GetForegroundWindow.restype = win.HWND
    api.SetProcessDPIAware()
    def launch(command):
        return subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                creationflags=subprocess.CREATE_NO_WINDOW)

    with (ThreadPoolExecutor(max_workers=1) as worker,
          launch([args.helper, "--story-mode"]) as proc,
          launch([*powershell("ocr.ps1"), "-Story", "-StreamInput"]) as reader):
        try:
            while not coach.reason:
                elapsed = round(time.monotonic()-started, 2)
                if elapsed >= args.seconds or (folder / "stop").exists():
                    coach.reason = "time limit or local stop"
                    break
                foreground = api.GetForegroundWindow()
                job = worker.submit(observe, proc, reader)
                while not job.done():
                    if panel:
                        panel.pump()
                    if rect and api.GetForegroundWindow() != foreground:
                        coach.reason = "game lost focus"
                    if time.monotonic() - started - elapsed > 25:
                        coach.reason = "observation timed out"
                        reader.kill()
                        proc.kill()
                        break
                    time.sleep(.05)
                if coach.reason:
                    break
                data = job.result()
                if api.GetForegroundWindow() != foreground:
                    data = None
                if data is None:
                    if rect:
                        coach.reason = "game lost focus"
                        break
                    if elapsed >= 60:
                        coach.reason = "game never came to front"
                        break
                    time.sleep(1)
                    continue
                if not rect:
                    coach.changed = elapsed
                rect, observation, words = data
                coach.accept(observation, elapsed)
                with (folder / "observations.jsonl").open("a", encoding="utf-8") as output:
                    print(json.dumps(dict(seconds=elapsed, screen=observation[0], cues=observation[1], words=words,
                                          objective=coach.message())), file=output)
                print(elapsed, observation[0], coach.message(), flush=True)
                if args.check:
                    coach.reason = coach.reason or "capture checked"
                    break
                if panel is None:
                    panel = Panel()
                panel.show(rect, coach.message())
                time.sleep(.25)
            if panel:
                panel.show(rect, coach.message())
                for _ in range(30):
                    panel.pump()
                    time.sleep(.1)
        finally:
            if panel:
                panel.close()
            write(folder / "summary.json", dict(status=coach.reason or "interrupted", visits=coach.visits))
    return 0 if coach.reason in ("complete", "capture checked") else 1


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--story-mode", action="store_true", required=True,
                        help="confirm offline Story Mode free roam is loaded")
    parser.add_argument("--check", action="store_true", help="check one foreground frame without a panel")
    parser.add_argument("--seconds", type=int, default=300)
    parser.add_argument("--helper", type=Path, default=ROOT / "target/debug/sledgehammer-story.exe")
    args = parser.parse_args()
    if not 5 <= args.seconds <= 900:
        parser.error("choose 5 to 900 seconds")
    raise SystemExit(run(args))
