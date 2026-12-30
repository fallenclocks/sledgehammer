"""Read-only terminal view for a running or completed passive snapshot."""
import math
from pathlib import Path
import re
import shutil
import sys
import time

from bridge import read

TERMINAL = {"finished", "failed", "cancelled", "interrupted"}
COPYING = "taking one data snapshot"
REPORTING = {"checking for a matching file scan", "comparing reports and writing the inventory",
             "writing the inventory"}


def locate(root, folder):
    if folder is None:
        candidates = (p for p in root.glob("passive-snapshot-*") if (p / "status.json").is_file())
        folder = max(candidates, key=started, default=None)
        if folder is None:
            raise FileNotFoundError("No snapshot runs found.")
    folder = Path(folder).resolve(strict=True)
    if folder.name.startswith(("passive-files-", "passive-play-")):
        raise ValueError("Choose a snapshot folder to watch.")
    if not (folder / "status.json").is_file():
        raise FileNotFoundError(f"No status.json in {folder}")
    return folder


def started(folder):
    # The first wrapper wrote only a phase and PID. Its output folder was new at launch.
    stat = folder.stat()
    return getattr(stat, "st_birthtime", stat.st_ctime)


def clock(seconds):
    minutes, secs = divmod(max(0, int(seconds)), 60)
    return f"{minutes:02}:{secs:02}"


def copied(log):
    if not log.is_file():
        return {}
    # The reader emits this once, before a potentially very long list of diagnostics.
    with log.open(encoding="utf-8", errors="replace") as f:
        text = f.read(4096)
    match = re.search(r"(\d+) MB of data copied, (\d+) MB of them could not be read", text)
    return dict(copy_mib=int(match[1]), unread_mib=int(match[2])) if match else {}


def analysis(log):
    """Read only recent milestones. Never stream individual candidate diagnostics."""
    with log.open("rb") as stream:
        stream.seek(max(0, stream.seek(0, 2) - 16384))
        lines = stream.read(16384).decode("utf-8", errors="replace").splitlines()
    for line in reversed(lines):
        percent = re.search(r"(unnamed lists|list owners): (\d{1,3})% scanned$", line)
        if percent:
            label = "Scanning unnamed lists" if percent[1] == "unnamed lists" else "Checking list owners"
            return f"{label}  {percent[2]}%"
        if " types, Layout {" in line:
            return "Preparing the snapshot report"
        if "matching names to records" in line or "the hashes are " in line:
            return "Matching names to records"
        if "Shape {" in line:
            return "Checking candidate layouts"
        if "ways to read lists without names" in line:
            return "Checking list owners"
        if "names of the owners found" in line:
            return "Checking named lists"
        if "ways to read them" in line or "owners of the lists found" in line:
            return "Finding the owners of named lists"
        if "names and pointers marked" in line or "lists of names" in line:
            return "Scanning named lists"
    return "Analyzing the copy"


def describe(folder, state):
    phase = state["status"]
    game = state.get("game", "the game")
    if phase == "waiting for game":
        return f"Waiting for {game}"
    if phase == "letting the game load":
        return f"Found {game} (PID {state['game_pid']}). Loading"
    if phase == "failed":
        return "Failed. " + str(state.get("reason", "See progress.log"))
    if phase == "cancelled":
        return "Cancelled before taking a snapshot."
    if phase == "finished":
        return "Snapshot finished."
    if phase in REPORTING or phase == "interrupted":
        return phase.capitalize()
    raise ValueError(f"Unknown snapshot status {phase!r}")


def outcome(folder, *, include_copy=True):
    report = folder / "index.html"
    if not report.is_file():
        raise FileNotFoundError(f"Missing snapshot report at {report}")
    summary = read(folder / "summary.json")
    lines = []
    if include_copy:
        coverage = summary if "copy_mib" in summary else copied(folder / "snapshot.log")
        if coverage:
            lines.append(f"Copied {coverage['copy_mib']:,} MiB ({coverage['unread_mib']:,} MiB unreadable).")
    snap = summary.get("snapshot")
    if isinstance(snap, dict):
        lines.append(f"{snap['types']:,} types and {snap['fields']:,} fields found.")
        if "named_types" in snap and "named_fields" in snap:
            lines.append(f"Readable names for {snap['named_types']:,} types and {snap['named_fields']:,} fields.")
    elif snap == "no list detected":
        lines.append("No type list detected in the snapshot.")
    else:
        raise ValueError(f"Invalid snapshot summary in {folder}")
    if "comparison" in summary:
        diff = summary["comparison"]
        lines.append(f"Compared with the earlier report. {diff['added']:,} newly seen type names, "
                     f"{diff['new_field_names']:,} new field names.")
    lines.append(f"Report  {report}")
    return lines


class Display:
    """Refresh a single line on a terminal and emit sparse heartbeats in logs."""
    def __init__(self, began):
        self.began = began
        self.previous = None
        self.last = 0
        self.width = 0
        self.reported_copy = False

    def scan(self, folder, *, once=False):
        log = folder / "snapshot.log"
        if not self.reported_copy:
            coverage = copied(log)
            if not coverage:
                self.show("Checking the game and copying data", final=once)
                return
            self.show(f"Copied {coverage['copy_mib']:,} MiB ({coverage['unread_mib']:,} MiB unreadable). "
                      "You can close the game.", final=True)
            self.reported_copy = True
        stage = "Preparing the snapshot report" if (folder / "types.json").is_file() else analysis(log)
        self.show(stage, final=once)

    def update(self, folder, state, *, once=False):
        final = state["status"] in TERMINAL
        self.began = state.get("started", self.began)
        if state["status"] == COPYING:
            self.scan(folder, once=once)
            return
        end = state.get("updated") if final else None
        if final and end is None:
            end = (folder / "status.json").stat().st_mtime
        lines = outcome(folder, include_copy=not self.reported_copy) if state["status"] == "finished" else []
        self.show(describe(folder, state), state.get("deadline"), final=final or once, end=end)
        for line in lines:
            print(line, flush=True)

    def show(self, text, deadline=None, *, final=False, end=None):
        now = end if end is not None else time.time()
        line = f"[{clock(now - self.began)}] {text}"
        if deadline:
            line += f"  ({clock(math.ceil(deadline - now))} left)"
        key = re.sub(r"  \d+%$", "", text)
        same = key == self.previous
        live = sys.stdout.isatty() and len(line) < shutil.get_terminal_size().columns
        if same and not final and now - self.last < (0.9 if live else 15):
            return
        if self.width and not (same and live):
            print()
        if live and same and self.width:
            line = "\r" + line.ljust(self.width)
        print(line, end="" if live and not final else "\n", flush=True)
        self.width = len(line.lstrip("\r")) if live and not final else 0
        self.previous, self.last = key, now


def worker_exited(pid):
    """Query a Windows worker's lifetime without opening the game or reading process data."""
    if sys.platform != "win32" or not isinstance(pid, int) or not 0 < pid < 2**32:
        return False
    import _winapi
    try:
        handle = _winapi.OpenProcess(_winapi.SYNCHRONIZE, False, pid)
    except OSError as exc:
        # ERROR_INVALID_PARAMETER means this PID no longer exists. Access denied is inconclusive.
        return exc.winerror == 87
    try:
        return _winapi.WaitForSingleObject(handle, 0) == _winapi.WAIT_OBJECT_0
    finally:
        _winapi.CloseHandle(handle)


def watch(folder, *, once=False, heading=True, worker=None):
    if heading:
        print(folder, flush=True)
    display = Display(started(folder))
    check_at = 0
    try:
        while True:
            state = read(folder / "status.json")
            if not isinstance(state, dict) or not isinstance(state.get("status"), str):
                raise ValueError(f"Invalid snapshot status in {folder}")
            if not once and state["status"] not in TERMINAL and time.monotonic() >= check_at:
                exited = worker.poll() is not None if worker else worker_exited(state.get("worker"))
                check_at = time.monotonic() + (1 if worker else 10)
                if exited:
                    # The worker may have finished between our first read and the process check.
                    state = read(folder / "status.json")
                    if state["status"] not in TERMINAL:
                        display.show(f"Worker exited before reporting completion. See {folder / 'progress.log'}",
                                     final=True)
                        return 1
            phase = state["status"]
            display.update(folder, state, once=once)
            if phase in ("failed", "interrupted"):
                return 1
            if phase in TERMINAL or once:
                return 0
            time.sleep(0.5)
    except KeyboardInterrupt:
        print("\nStopped watching. The snapshot worker was left alone.")
        return 0
