"""One local writer per install. The monitor receives fixed text and counts only."""
from contextlib import contextmanager
import os
import sys
from threading import Event, Lock, Thread
import time

from ledger import atomic, require

TITLES = {
    "select": "Checking the installation",
    "reviews": "Checking previous observations",
    "search": "Looking for requested IDs",
    "validate": "Checking the candidate table",
    "private": "Private draft only",
    "empty": "No supported IDs yet",
    "blocked": "Evidence needs review",
    "unavailable": "Validator unavailable",
    "failed": "Check the local run log",
    "needs_exe": "Choose the game executable",
    "no_exe": "No supported executable",
    "preparing": "Another scan is running",
    "paused": "Paused by owner",
    "stopped": "Stopped by owner",
}


@contextmanager
def writer(folder):
    """An OS lock releases on abrupt exit. Never unlink another writer's lock."""
    with (folder / "writer.lock").open("a+b") as stream:
        stream.seek(0)
        try:
            if os.name == "nt":
                import msvcrt
                msvcrt.locking(stream.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            raise RuntimeError("Workspace in use. Follow its existing status.json.") from exc
        yield


class Progress:
    def __init__(self, folder):
        self.path = folder / "status.json"
        self.lock = Lock()
        self.stop = Event()
        self.data = dict(schema="sledgehammer.offline-status/1", library=True, seq=0,
                         required=0, covered=0, ids=0, supporting=0, launches=0, finished=False)

    def _save(self):
        self.data["updated"] = int(time.time())
        atomic(self.path, self.data)

    def step(self, phase, *, finished=False, **counts):
        with self.lock:
            require(not self.data["finished"] and phase in TITLES, "invalid_progress")
            self.data.update(phase=phase, title=TITLES[phase], seq=self.data["seq"] + 1,
                             progress_at=int(time.time()), finished=finished, **counts)
            self._save()
            print(f"[library] {self.data['title']}", file=sys.stderr, flush=True)

    def _beat(self):
        while not self.stop.wait(1):
            with self.lock:
                if self.data["finished"]:
                    return
                try:
                    self._save()
                except OSError:
                    # A locked viewer file can miss a heartbeat without cancelling work.
                    continue

    def __enter__(self):
        self.step("select")
        self.worker = Thread(target=self._beat, daemon=True)
        self.worker.start()
        return self

    def __exit__(self, error, *_):
        self.stop.set()
        self.worker.join()
        if error and not self.data["finished"]:
            self.step("failed", finished=True)
