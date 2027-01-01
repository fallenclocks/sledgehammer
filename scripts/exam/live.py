"""Starts a Windows game under Wine and reads it from outside. Linux only, and only for the exam."""
from pathlib import Path
import os
import shutil
import struct
import subprocess
import time

TYPES = {"i8": "<b", "u8": "<B", "bool": "<B", "i16": "<h", "u16": "<H", "i32": "<i", "u32": "<I",
         "i64": "<q", "u64": "<Q", "ptr": "<Q", "f32": "<f", "f64": "<d"}


class Desk:
    """One screen and one Wine folder, so that two games can run side by side."""

    def __init__(self, number, prefix):
        self.display, self.prefix = f":{number}", Path(prefix)
        self.screen = subprocess.Popen(["Xvfb", self.display, "-screen", "0", "1280x800x24"],
                                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        # Nothing of the caller's environment may reach the game or the tool.
        self.env = dict(PATH=os.environ["PATH"], HOME=os.environ.get("HOME", "/root"),
                        WINEPREFIX=str(self.prefix), WINEDEBUG="-all", DISPLAY=self.display,
                        WINEDLLOVERRIDES="winemenubuilder.exe=d;mscoree=d;mshtml=d")
        time.sleep(1)
        if self.screen.poll() is not None:
            raise RuntimeError(f"no screen {self.display}. Is another exam running?")
        if not (self.prefix / "system.reg").exists():
            self.prefix.mkdir(parents=True, exist_ok=True)
            subprocess.run(["wineboot", "-i"], env=self.env, timeout=180, check=True,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def appdata(self):
        users = self.prefix / "drive_c/users"
        mine = [u for u in users.iterdir() if (u / "AppData/Roaming").is_dir()]
        return mine[0] / "AppData/Roaming"

    def keys(self, *names, window=None):
        if window:  # Without a window manager, a game with several windows can lose the keyboard.
            found = subprocess.run(["xdotool", "search", "--name", window], env=self.env, timeout=30,
                                   capture_output=True, text=True, check=False).stdout.split()
            if found:
                subprocess.run(["xdotool", "windowfocus", found[-1]], env=self.env, timeout=30, check=False)
        subprocess.run(["xdotool", "key", "--delay", "120", *names], env=self.env, timeout=30,
                       check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def click(self, x, y):
        subprocess.run(["xdotool", "mousemove", str(x), str(y), "sleep", "0.3", "click", "1"],
                       env=self.env, timeout=30, check=False)

    def picture(self, path):
        subprocess.run(["import", "-window", "root", str(path)], env=self.env, timeout=30, check=False)

    def close(self):
        subprocess.run(["wineserver", "-k"], env=self.env, timeout=30, check=False)
        self.screen.terminate()
        self.screen.wait()


class Running:
    """A running game. Reads and changes its memory like a debugger would."""

    def __init__(self, desk, folder, exe, args, log):
        self.desk, self.exe = desk, (Path(folder) / exe).resolve()
        with open(log, "ab") as out:
            self.wine = subprocess.Popen(["wine", f"./{exe}", *args], cwd=folder, env=desk.env,
                                         stdout=out, stderr=out, stdin=subprocess.DEVNULL)
        self.pid = self.base = None
        end = time.time() + 60
        while time.time() < end and self.wine.poll() is None:
            if self._find():
                return
            time.sleep(0.2)
        raise RuntimeError(f"{exe} did not start, see {log}")

    def _find(self):
        for maps in Path("/proc").glob("[0-9]*/maps"):
            try:
                if self.desk.env["WINEPREFIX"].encode() not in (maps.parent / "environ").read_bytes():
                    continue
                for line in maps.read_text().splitlines():
                    part = line.split(None, 5)
                    if len(part) == 6 and part[2] == "00000000" and part[5] == str(self.exe):
                        self.pid, self.base = int(maps.parent.name), int(part[0].split("-")[0], 16)
                        return True
            except OSError:
                continue
        return False

    def alive(self):
        return Path(f"/proc/{self.pid}/maps").exists() and self.wine.poll() is None

    def read(self, at, size):
        with open(f"/proc/{self.pid}/mem", "rb", buffering=0) as mem:
            mem.seek(at)
            data = mem.read(size)
        if len(data) != size:
            raise OSError("short read")
        return data

    def number(self, at, kind):
        return struct.unpack(TYPES[kind], self.read(at, struct.calcsize(TYPES[kind])))[0]

    def write(self, at, kind, value):
        value = value if kind in ("f32", "f64") else int(value)
        with open(f"/proc/{self.pid}/mem", "r+b", buffering=0) as mem:
            mem.seek(at)
            mem.write(struct.pack(TYPES[kind], value))

    def follow(self, path):
        """The address at the end of a path: a global, and what to add after each pointer."""
        at = self.base + path[0]
        for step in path[1:]:
            pointer = self.number(at, "ptr")
            if pointer < 0x10000:
                raise OSError("empty pointer")
            at = pointer + step
        return at

    def stop(self):
        # A hard end keeps the save as it was, so every start is the same.
        if self.pid and Path(f"/proc/{self.pid}").exists():
            try:
                os.kill(self.pid, 9)
            except ProcessLookupError:
                pass
        try:
            self.wine.wait(20)
        except subprocess.TimeoutExpired:
            self.wine.kill()
        subprocess.run(["wineserver", "-k"], env=self.desk.env, timeout=30, check=False)
        time.sleep(1)


def put_save(source, target, clean=None):
    """A fresh copy of the exam's own save. `clean` says what to take away when others live there."""
    if clean is None:
        shutil.rmtree(target, ignore_errors=True)
    for pattern in clean or []:
        for old in target.glob(pattern):
            old.unlink()
    shutil.copytree(source, target, dirs_exist_ok=True)
